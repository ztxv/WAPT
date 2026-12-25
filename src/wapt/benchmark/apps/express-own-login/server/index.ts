import { createApp } from './app.js';
import { openDb } from './db.js';

const port = Number(process.env.PORT ?? 4100);
createApp(openDb(process.env.DB_FILE ?? 'chores.db')).listen(port, () => {
  console.log(`Chore Chart is on http://localhost:${port}`);
});
