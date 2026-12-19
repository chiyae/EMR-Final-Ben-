import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import { getDatabaseUrl, isLocalDatabaseUrl } from './connection.ts';
import * as schema from './schema.ts';

declare global {
  var _postgresPool: Pool | undefined;
}

export const createPool = () => {
  if (!global._postgresPool) {
    const connectionString = getDatabaseUrl();
    const useSsl =
      process.env['SQL_SSL'] === 'true' || Boolean(connectionString && !isLocalDatabaseUrl(connectionString));

    if (!connectionString && !process.env['SQL_HOST']) {
      console.error(
        'No database configured: set DATABASE_URL (Neon) or SQL_HOST/SQL_USER/SQL_PASSWORD/SQL_DB_NAME.'
      );
    }

    global._postgresPool = new Pool(
      connectionString
        ? {
            connectionString,
            ssl: useSsl ? { rejectUnauthorized: false } : undefined,
            max: 10,
            connectionTimeoutMillis: 15000,
          }
        : {
            host: process.env['SQL_HOST'],
            port: process.env['SQL_PORT'] ? Number(process.env['SQL_PORT']) : 5432,
            user: process.env['SQL_USER'],
            password: process.env['SQL_PASSWORD'],
            database: process.env['SQL_DB_NAME'],
            ssl: useSsl ? { rejectUnauthorized: false } : undefined,
            max: 10,
            connectionTimeoutMillis: 15000,
          }
    );

    global._postgresPool.on('error', (err) => {
      console.error('Unexpected error on idle SQL pool client:', err);
    });
  }
  return global._postgresPool;
};

const pool = createPool();
export const db = drizzle(pool, { schema });
