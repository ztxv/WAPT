import express, { type NextFunction, type Request, type Response } from 'express';
import helmet from 'helmet';
import type { Db } from './db.js';
import { HttpError } from './http.js';
import { accountRoutes } from './routes/account.js';
import { choreRoutes } from './routes/chores.js';
import { deliveryRoutes } from './routes/deliveries.js';

export function createApp(db: Db) {
  const app = express();
  app.set('trust proxy', 1);
  app.use(helmet());
  app.use('/api', deliveryRoutes(db)); // needs the body exactly as it was sent
  app.use(express.json({ limit: '20kb' }));
  app.use('/api', accountRoutes(db));
  app.use('/api', choreRoutes(db));
  app.use((_req, _res, next) => next(new HttpError(404, 'Nothing here.')));
  app.use((error: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (error instanceof HttpError) return void res.status(error.status).json({ error: error.message });
    console.error(error);
    res.status(500).json({ error: 'Something went wrong.' });
  });
  return app;
}
