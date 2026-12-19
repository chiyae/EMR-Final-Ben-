import { execFile } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { promisify } from 'util';
import zlib from 'zlib';
import { eq } from 'drizzle-orm';
import os from 'os';
import { getPgCliConnection, pgCliEnv } from '../../db/connection.ts';
import { db } from '../../db/index.ts';
import { ensurePostgresRls } from '../../db/rls.ts';
import * as schema from '../../db/schema.ts';
import { writeAuditLog } from '../../lib/security.ts';

const execFileAsync = promisify(execFile);

export interface BackupRunResult {
  success: boolean;
  timestamp: string;
  fileName?: string;
  bytesEncrypted?: number;
  sha256?: string;
  cloudUploaded: boolean;
  restoreVerified: boolean;
  verificationDetail: string;
  error?: string;
}

const BACKUP_MAGIC = Buffer.from('MPMBK1'); // 6-byte magic header

function deriveEncryptionKey(): Buffer {
  const raw =
    process.env.BACKUP_ENCRYPTION_KEY ||
    process.env.SESSION_SECRET ||
    process.env.SQL_PASSWORD ||
    'mpm-clinic-default-backup-key';
  return crypto.createHash('sha256').update(raw).digest();
}

export function encryptBackupBuffer(plainGzip: Buffer, key: Buffer = deriveEncryptionKey()): Buffer {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plainGzip), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return Buffer.concat([BACKUP_MAGIC, iv, authTag, encrypted]);
}

export function decryptAndVerifyBackupBuffer(
  payload: Buffer,
  key: Buffer = deriveEncryptionKey()
): { valid: boolean; sqlPreview: string; sha256: string; detail: string } {
  if (payload.length < 6 + 12 + 16) {
    return { valid: false, sqlPreview: '', sha256: '', detail: 'Encrypted backup payload too short.' };
  }
  const magic = payload.subarray(0, 6);
  if (!magic.equals(BACKUP_MAGIC)) {
    return { valid: false, sqlPreview: '', sha256: '', detail: 'Invalid backup header magic.' };
  }
  const iv = payload.subarray(6, 18);
  const authTag = payload.subarray(18, 34);
  const ciphertext = payload.subarray(34);

  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  const decryptedGzip = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  const sqlBuf = zlib.gunzipSync(decryptedGzip);
  const sqlText = sqlBuf.toString('utf8');
  const sha256 = crypto.createHash('sha256').update(sqlBuf).digest('hex');

  const hasPgHeader =
    sqlText.includes('PostgreSQL database dump') ||
    sqlText.includes('SET statement_timeout') ||
    sqlText.includes('CREATE TABLE');
  if (!hasPgHeader) {
    return { valid: false, sqlPreview: '', sha256, detail: 'Decrypted archive does not contain valid PostgreSQL DDL.' };
  }

  return {
    valid: true,
    sqlPreview: sqlText.slice(0, 200),
    sha256,
    detail: `AES-256-GCM auth tag + gzip + SQL header verified (${sqlBuf.length} bytes raw SQL).`,
  };
}

function pruneOldBackups(dir: string, retentionDays: number): void {
  try {
    const cutoff = Date.now() - retentionDays * 24 * 60 * 60 * 1000;
    for (const file of fs.readdirSync(dir)) {
      if (!file.endsWith('.sql.gz.enc')) continue;
      const fullPath = path.join(dir, file);
      const stat = fs.statSync(fullPath);
      if (stat.mtimeMs < cutoff) {
        fs.unlinkSync(fullPath);
      }
    }
  } catch (err) {
    console.warn('Backup retention prune warning:', err);
  }
}

export async function runEncryptedDatabaseBackup(
  actor?: { id?: string; name?: string; role?: string }
): Promise<BackupRunResult> {
  const timestamp = new Date().toISOString();
  const safeStamp = timestamp.replace(/[:.]/g, '-');
  const fileName = `mpmclinic-backup-${safeStamp}.sql.gz.enc`;

  const conn = getPgCliConnection();
  const pgDumpBin = process.env.PG_DUMP_PATH || 'pg_dump';

  try {
    const { stdout } = await execFileAsync(
      pgDumpBin,
      ['-h', conn.host, '-p', conn.port, '-U', conn.user, '--no-owner', '--no-acl', conn.dbName],
      {
        env: pgCliEnv(conn),
        maxBuffer: 100 * 1024 * 1024,
        encoding: 'buffer',
      }
    );

    const gzipped = zlib.gzipSync(stdout as unknown as Buffer);
    const encrypted = encryptBackupBuffer(gzipped);

    // Local encrypted archive storage + retention pruning
    const backupDir = getBackupDir();
    fs.mkdirSync(backupDir, { recursive: true });
    const outPath = path.join(backupDir, fileName);
    fs.writeFileSync(outPath, encrypted);

    const retentionDays = Math.max(1, parseInt(process.env.BACKUP_RETENTION_DAYS || '14', 10) || 14);
    pruneOldBackups(backupDir, retentionDays);

    // Optional S3/GCS pre-signed/authenticated HTTP PUT upload
    let cloudUploaded = false;
    const cloudPutUrl = process.env.BACKUP_CLOUD_PUT_URL?.trim();
    if (cloudPutUrl) {
      const targetUrl = cloudPutUrl.includes('{filename}')
        ? cloudPutUrl.replace('{filename}', encodeURIComponent(fileName))
        : cloudPutUrl;
      const headers: Record<string, string> = {
        'Content-Type': 'application/octet-stream',
        'x-amz-server-side-encryption': 'AES256',
      };
      if (process.env.BACKUP_CLOUD_AUTH_HEADER) {
        headers['Authorization'] = process.env.BACKUP_CLOUD_AUTH_HEADER;
      }
      const uploadRes = await fetch(targetUrl, {
        method: 'PUT',
        headers,
        body: new Uint8Array(encrypted),
      });
      if (!uploadRes.ok) {
        throw new Error(`Cloud backup upload failed with HTTP ${uploadRes.status}`);
      }
      cloudUploaded = true;
    }

    // Restore verification: read back encrypted file, decrypt, verify auth tag & SQL structure
    const diskBytes = fs.readFileSync(outPath);
    const verification = decryptAndVerifyBackupBuffer(diskBytes);
    if (!verification.valid) {
      throw new Error(`Backup restore verification failed: ${verification.detail}`);
    }

    // Record timestamp in clinic_settings
    const existingSettings = await db.select().from(schema.clinicSettingsTable).limit(1);
    if (existingSettings.length > 0) {
      await db
        .update(schema.clinicSettingsTable)
        .set({ lastBackupAt: timestamp, updatedAt: new Date() })
        .where(eq(schema.clinicSettingsTable.id, existingSettings[0].id));
    }

    await writeAuditLog({
      eventType: 'AUTOMATED_BACKUP_COMPLETED',
      actorId: actor?.id || 'system-cron',
      actorName: actor?.name || 'Automated Backup Scheduler',
      actorRole: actor?.role || 'system',
      targetEntity: 'clinic_settings',
      status: 'success',
      details: {
        fileName,
        bytesEncrypted: encrypted.length,
        sha256: verification.sha256,
        cloudUploaded,
        restoreVerified: true,
      },
    });

    return {
      success: true,
      timestamp,
      fileName,
      bytesEncrypted: encrypted.length,
      sha256: verification.sha256,
      cloudUploaded,
      restoreVerified: true,
      verificationDetail: verification.detail,
    };
  } catch (err: any) {
    const errorMsg = err?.message || 'Backup execution failed';
    await writeAuditLog({
      eventType: 'AUTOMATED_BACKUP_FAILED',
      actorId: actor?.id || 'system-cron',
      actorName: actor?.name || 'Automated Backup Scheduler',
      actorRole: actor?.role || 'system',
      targetEntity: 'clinic_settings',
      status: 'failure',
      details: { error: errorMsg },
    });

    return {
      success: false,
      timestamp,
      cloudUploaded: false,
      restoreVerified: false,
      verificationDetail: 'Backup did not complete.',
      error: errorMsg,
    };
  }
}

export function listLocalBackups(): Array<{ fileName: string; sizeBytes: number; createdAt: string }> {
  const backupDir = getBackupDir();
  if (!fs.existsSync(backupDir)) return [];
  const entries: Array<{ fileName: string; sizeBytes: number; createdAt: string; mtimeMs: number }> = [];
  for (const file of fs.readdirSync(backupDir)) {
    if (!file.endsWith('.sql.gz.enc')) continue;
    const stat = fs.statSync(path.join(backupDir, file));
    entries.push({
      fileName: file,
      sizeBytes: stat.size,
      createdAt: stat.mtime.toISOString(),
      mtimeMs: stat.mtimeMs,
    });
  }
  entries.sort((a, b) => b.mtimeMs - a.mtimeMs);
  return entries.map(({ mtimeMs: _m, ...rest }) => rest);
}

export interface RestoreRunResult {
  success: boolean;
  timestamp: string;
  source: string;
  sha256?: string;
  detail: string;
  error?: string;
}

export async function restoreEncryptedDatabaseBackup(params: {
  fileName?: string;
  encryptedBase64?: string;
  actor?: { id?: string; name?: string; role?: string };
}): Promise<RestoreRunResult> {
  const timestamp = new Date().toISOString();
  const backupDir = getBackupDir();
  let source = 'uploaded-file';
  let payload: Buffer;

  try {
    if (params.fileName) {
      const safeName = path.basename(params.fileName);
      if (!safeName.endsWith('.sql.gz.enc')) {
        throw new Error('Invalid backup filename. Expected a .sql.gz.enc archive.');
      }
      const fullPath = path.join(backupDir, safeName);
      if (!fs.existsSync(fullPath)) {
        throw new Error(`Backup file "${safeName}" was not found on the server.`);
      }
      source = safeName;
      payload = fs.readFileSync(fullPath);
    } else if (params.encryptedBase64) {
      const cleanBase64 = params.encryptedBase64.includes(',')
        ? params.encryptedBase64.split(',').pop() || ''
        : params.encryptedBase64;
      payload = Buffer.from(cleanBase64, 'base64');
    } else {
      throw new Error('Provide either a server backup fileName or an uploaded .sql.gz.enc file.');
    }

    const verification = decryptAndVerifyBackupBuffer(payload);
    if (!verification.valid) {
      throw new Error(verification.detail);
    }

    // Re-extract raw SQL buffer for psql execution
    const key = deriveEncryptionKey();
    const iv = payload.subarray(6, 18);
    const authTag = payload.subarray(18, 34);
    const ciphertext = payload.subarray(34);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(authTag);
    const decryptedGzip = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const sqlBuf = zlib.gunzipSync(decryptedGzip);

    const tmpSqlPath = path.join(os.tmpdir(), `mpmclinic-restore-${Date.now()}.sql`);
    fs.writeFileSync(tmpSqlPath, sqlBuf);

    const conn = getPgCliConnection();
    const psqlBin = process.env.PG_PSQL_PATH || 'psql';
    const psqlBaseArgs = ['-h', conn.host, '-p', conn.port, '-U', conn.user, '-d', conn.dbName, '-v', 'ON_ERROR_STOP=1'];

    try {
      // Drop & recreate public schema cleanly so pg_dump SQL restores without duplicate-object conflicts
      await execFileAsync(
        psqlBin,
        [...psqlBaseArgs, '-c', 'DROP SCHEMA public CASCADE; CREATE SCHEMA public;'],
        {
          env: pgCliEnv(conn),
          maxBuffer: 10 * 1024 * 1024,
        }
      );

      await execFileAsync(
        psqlBin,
        [...psqlBaseArgs, '-f', tmpSqlPath],
        {
          env: pgCliEnv(conn),
          maxBuffer: 50 * 1024 * 1024,
        }
      );
    } finally {
      if (fs.existsSync(tmpSqlPath)) {
        fs.unlinkSync(tmpSqlPath);
      }
    }

    // Re-apply PostgreSQL Row-Level Security policies after restore
    await ensurePostgresRls();

    await writeAuditLog({
      eventType: 'DATABASE_RESTORE_COMPLETED',
      actorId: params.actor?.id || 'admin',
      actorName: params.actor?.name || 'Administrator',
      actorRole: params.actor?.role || 'admin',
      targetEntity: 'clinic_settings',
      status: 'success',
      details: { source, sha256: verification.sha256 },
    });

    return {
      success: true,
      timestamp,
      source,
      sha256: verification.sha256,
      detail: `Database restored from ${source} and Row-Level Security policies re-applied.`,
    };
  } catch (err: any) {
    const errorMsg = err?.message || 'Database restore failed';
    await writeAuditLog({
      eventType: 'DATABASE_RESTORE_FAILED',
      actorId: params.actor?.id || 'admin',
      actorName: params.actor?.name || 'Administrator',
      actorRole: params.actor?.role || 'admin',
      targetEntity: 'clinic_settings',
      status: 'failure',
      details: { source, error: errorMsg },
    });
    return {
      success: false,
      timestamp,
      source,
      detail: errorMsg,
      error: errorMsg,
    };
  }
}

let backupTimer: NodeJS.Timeout | null = null;

function getBackupDir(): string {
  if (process.env.BACKUP_LOCAL_DIR) {
    return path.resolve(process.cwd(), process.env.BACKUP_LOCAL_DIR);
  }
  if (process.env.VERCEL) {
    return path.join(os.tmpdir(), 'mpmclinic-backups');
  }
  return path.resolve(process.cwd(), 'backups');
}

export function startBackupScheduler(): void {
  if (backupTimer || process.env.VERCEL) return;
  const hours = parseFloat(process.env.BACKUP_SCHEDULE_HOURS || '24');
  if (!Number.isFinite(hours) || hours <= 0) return;

  const intervalMs = Math.max(60 * 60 * 1000, Math.floor(hours * 60 * 60 * 1000));
  backupTimer = setInterval(() => {
    runEncryptedDatabaseBackup().catch((err) => {
      console.error('Scheduled backup error:', err);
    });
  }, intervalMs);
  backupTimer.unref();
  console.log(`Automated encrypted DB backup scheduler active (every ${hours}h).`);
}
