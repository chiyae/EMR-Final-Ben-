import '../src/db/connection.ts';
import { createExpressApp } from '../src/server/app.ts';

const app = createExpressApp();

export default app;
