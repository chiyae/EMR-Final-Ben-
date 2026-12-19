import { sql } from 'drizzle-orm';
import { db } from './index.ts';
import { BOOTSTRAP_STATEMENTS, EXPECTED_COLUMNS } from './schemaBootstrap.generated.ts';

// Postgres codes for "already exists" outcomes, which are expected when re-applying DDL.
const IGNORABLE_CODES = new Set(['42710', '42P07', '42701', '42P16']);

let ensurePromise: Promise<void> | null = null;

async function findMissingColumns(): Promise<string[]> {
  const res = await db.execute(sql`
    SELECT table_name, column_name
    FROM information_schema.columns
    WHERE table_schema = 'public'
  `);
  const present = new Set((res.rows as Array<{ table_name: string; column_name: string }>).map((r) => `${r.table_name}.${r.column_name}`));
  const missing: string[] = [];
  for (const [table, columns] of Object.entries(EXPECTED_COLUMNS)) {
    for (const column of columns) {
      if (!present.has(`${table}.${column}`)) missing.push(`${table}.${column}`);
    }
  }
  return missing;
}

async function applyBootstrap(missing: string[]): Promise<void> {
  console.warn(`Database schema is incomplete (${missing.length} missing columns/tables, e.g. ${missing.slice(0, 5).join(', ')}). Applying schema bootstrap...`);
  let failures = 0;
  for (const statement of BOOTSTRAP_STATEMENTS) {
    try {
      await db.execute(sql.raw(statement));
    } catch (err: any) {
      const code = err?.code ?? err?.cause?.code;
      if (IGNORABLE_CODES.has(code)) continue;
      failures += 1;
      console.error(`Schema bootstrap statement failed [${code ?? 'unknown'}]: ${statement.slice(0, 120)} -> ${err?.message}`);
    }
  }
  const stillMissing = await findMissingColumns();
  if (stillMissing.length > 0) {
    throw new Error(`Schema bootstrap incomplete; still missing: ${stillMissing.slice(0, 10).join(', ')} (${failures} statements failed).`);
  }
  console.log('Database schema bootstrap complete.');
}

/**
 * Makes sure every table and column the app expects exists in the connected database.
 * It is a cheap catalog check on the happy path and only runs DDL when something is missing.
 */
export function ensureSchema(): Promise<void> {
  if (!ensurePromise) {
    ensurePromise = (async () => {
      const missing = await findMissingColumns();
      if (missing.length > 0) await applyBootstrap(missing);
    })().catch((err) => {
      ensurePromise = null;
      throw err;
    });
  }
  return ensurePromise;
}
