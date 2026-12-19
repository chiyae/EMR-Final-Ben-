import dotenv from 'dotenv';

// Vercel/v0 write project env vars to .env.development.local; plain `dotenv/config` only reads `.env`.
dotenv.config({ path: ['.env.development.local', '.env.local', '.env'], quiet: true });

const POOLED_URL_KEYS = ['DATABASE_URL', 'POSTGRES_URL', 'EMR_DATABASE_URL', 'EMR_POSTGRES_URL'] as const;

const UNPOOLED_URL_KEYS = [
  'DATABASE_URL_UNPOOLED',
  'POSTGRES_URL_NON_POOLING',
  'EMR_DATABASE_URL_UNPOOLED',
  'EMR_POSTGRES_URL_NON_POOLING',
] as const;

function firstDefined(keys: readonly string[]): string | undefined {
  for (const key of keys) {
    const value = process.env[key]?.trim();
    if (value) return value;
  }
  return undefined;
}

/** Pooled (PgBouncer) URL for application queries. */
export function getDatabaseUrl(): string | undefined {
  return firstDefined(POOLED_URL_KEYS) ?? firstDefined(UNPOOLED_URL_KEYS);
}

/** Direct URL for migrations, pg_dump and psql, which need session-level features. */
export function getUnpooledDatabaseUrl(): string | undefined {
  return firstDefined(UNPOOLED_URL_KEYS) ?? firstDefined(POOLED_URL_KEYS);
}

export function isLocalDatabaseUrl(url: string): boolean {
  return url.includes('localhost') || url.includes('127.0.0.1');
}

export interface PgCliConnection {
  host: string;
  port: string;
  user: string;
  password: string;
  dbName: string;
  sslMode?: string;
}

/** Connection parameters for pg_dump/psql, passed via flags + env so the password never appears in argv. */
export function getPgCliConnection(): PgCliConnection {
  const url = getUnpooledDatabaseUrl();
  if (url) {
    const parsed = new URL(url);
    return {
      host: parsed.hostname,
      port: parsed.port || '5432',
      user: decodeURIComponent(parsed.username),
      password: decodeURIComponent(parsed.password),
      dbName: decodeURIComponent(parsed.pathname.replace(/^\//, '')),
      sslMode: parsed.searchParams.get('sslmode') ?? (isLocalDatabaseUrl(url) ? undefined : 'require'),
    };
  }
  return {
    host: process.env.SQL_HOST || 'localhost',
    port: process.env.SQL_PORT || '5432',
    user: process.env.SQL_ADMIN_USER || process.env.SQL_USER || 'postgres',
    password: process.env.SQL_ADMIN_PASSWORD || process.env.SQL_PASSWORD || '',
    dbName: process.env.SQL_DB_NAME || 'opd-clinic-portal',
    sslMode: process.env.SQL_SSL === 'true' ? 'require' : undefined,
  };
}

export function pgCliEnv(conn: PgCliConnection): NodeJS.ProcessEnv {
  return {
    ...process.env,
    PGPASSWORD: conn.password,
    ...(conn.sslMode ? { PGSSLMODE: conn.sslMode } : {}),
  };
}
