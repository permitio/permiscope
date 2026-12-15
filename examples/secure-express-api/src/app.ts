import RedisStore from 'connect-redis';
import cors from 'cors';
import express from 'express';
import rateLimit from 'express-rate-limit';
import session from 'express-session';
import helmet from 'helmet';
import { createClient } from 'redis';
import { config } from './config';
import { requireAuth, requireRole } from './middleware/auth';
import adminRouter from './routes/admin';
import assistantRouter from './routes/assistant';
import authRouter from './routes/auth';
import invoicesRouter from './routes/invoices';
import orgsRouter from './routes/orgs';
import projectsRouter from './routes/projects';
import shareRouter from './routes/share';
import usersRouter from './routes/users';
import webhooksRouter from './routes/webhooks';

export interface AppOptions {
  sessionStore?: session.Store;
}

function redisSessionStore(): session.Store {
  const client = createClient({ url: config.redisUrl });
  client.connect().catch((err) => console.error('redis_connect_failed', err));
  return new RedisStore({ client, prefix: 'acme:sess:' });
}

export function createApp(options: AppOptions = {}) {
  const app = express();
  const apiLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: 300,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    message: { error: 'too_many_requests' },
  });

  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(helmet());
  app.use(cors({ origin: config.allowedOrigins, credentials: true }));

  // Signature-verified webhooks need the raw body, so they are mounted before the JSON parser.
  app.use('/webhooks', webhooksRouter);

  app.use(express.json({ limit: '1mb' }));
  app.use(
    session({
      name: '__Host-acme.sid',
      secret: config.sessionSecret,
      store: options.sessionStore ?? redisSessionStore(),
      resave: false,
      saveUninitialized: false,
      cookie: {
        secure: true,
        httpOnly: true,
        sameSite: 'lax',
        path: '/',
        maxAge: 8 * 60 * 60 * 1000,
      },
    }),
  );

  app.get('/healthz', (_req, res) => {
    res.json({ ok: true });
  });

  app.use('/auth', authRouter);
  app.use('/share', shareRouter);

  // Before the login check, so that guessing tokens is limited too.
  app.use('/api', apiLimiter, requireAuth);
  app.use('/api/invoices', invoicesRouter);
  app.use('/api/projects', projectsRouter);
  app.use('/api/orgs', orgsRouter);
  app.use('/api/users', usersRouter);
  app.use('/api/admin', requireRole('admin'), adminRouter);
  app.use('/api/assistant', assistantRouter);

  app.use((err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    console.error(err);
    res.status(500).json({ error: 'internal_error' });
  });

  return app;
}
