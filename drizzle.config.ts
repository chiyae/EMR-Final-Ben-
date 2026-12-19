import { defineConfig } from 'drizzle-kit';
import { getUnpooledDatabaseUrl } from './src/db/connection.ts';

const connectionString = getUnpooledDatabaseUrl();
const sqlHost = process.env.SQL_HOST;
const sqlDbName = process.env.SQL_DB_NAME;
const user = process.env.SQL_ADMIN_USER || process.env.SQL_USER;
const password = process.env.SQL_ADMIN_PASSWORD || process.env.SQL_PASSWORD;

if (!connectionString && (!sqlHost || !sqlDbName || !user || !password)) {
  throw new Error(
    'Set DATABASE_URL (Neon) or SQL_HOST, SQL_DB_NAME, SQL_USER and SQL_PASSWORD before running drizzle-kit.'
  );
}

export default defineConfig({
  schema: './src/db/schema.ts',
  out: './drizzle',
  dialect: 'postgresql',
  schemaFilter: ['public'],
  dbCredentials: connectionString
    ? { url: connectionString }
    : {
        host: sqlHost!,
        port: process.env.SQL_PORT ? Number(process.env.SQL_PORT) : 5432,
        user: user!,
        password: password!,
        database: sqlDbName!,
        ssl: process.env.SQL_SSL === 'true' ? { rejectUnauthorized: false } : false,
      },
  verbose: true,
});
