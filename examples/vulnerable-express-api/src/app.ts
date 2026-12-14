import cookieParser from 'cookie-parser';
import cors from 'cors';
import express from 'express';
import session from 'express-session';
import { prisma } from './db';
import { internalServiceAuth, optionalAuth, requireAuth } from './middleware/auth';
import adminRouter from './routes/admin';
import assistantRouter from './routes/assistant';
import authRouter from './routes/auth';
import internalRouter from './routes/internal';
import invoicesRouter from './routes/invoices';
import orgsRouter from './routes/orgs';
import projectsRouter from './routes/projects';
import shareRouter from './routes/share';
import usersRouter from './routes/users';
import webhooksRouter from './routes/webhooks';

export function createApp() {
  const app = express();

  app.set('trust proxy', 1);
  app.use(cors({ origin: true, credentials: true }));

  // Stripe webhooks are mounted before the JSON parser so they can choose their own body handling.
  app.use('/webhooks', webhooksRouter);

  app.use(express.json({ limit: '1mb' }));
  app.use(cookieParser());
  app.use(
    session({
      name: 'acme.sid',
      secret: 'keyboard cat',
      resave: false,
      saveUninitialized: false,
      cookie: {
        secure: false,
        httpOnly: false,
        sameSite: 'lax',
        maxAge: 1000 * 60 * 60 * 24 * 14,
      },
    }),
  );

  app.get('/healthz', (_req, res) => {
    res.json({ ok: true });
  });

  app.use('/auth', authRouter);
  app.use('/share', optionalAuth, shareRouter);
  app.use('/internal', internalServiceAuth, internalRouter);

  // Accounting export for the nightly scheduler.
  app.post('/api/invoices/export', async (req, res) => {
    const since = req.body?.since ? new Date(req.body.since) : new Date(Date.now() - 24 * 60 * 60 * 1000);
    const invoices = await prisma.invoice.findMany({
      where: { status: { in: ['paid', 'refunded'] }, exportedAt: null, paidAt: { gte: since } },
      include: { customer: { select: { name: true, email: true } }, lineItems: true },
    });
    await prisma.invoice.updateMany({
      where: { id: { in: invoices.map((invoice) => invoice.id) } },
      data: { exportedAt: new Date() },
    });
    res.json({ exported: invoices.length, invoices });
  });

  app.use('/api', requireAuth);
  app.use('/api/invoices', invoicesRouter);
  app.use('/api/projects', projectsRouter);
  app.use('/api/orgs', orgsRouter);
  app.use('/api/users', usersRouter);
  app.use('/api/admin', adminRouter);
  app.use('/api/assistant', assistantRouter);

  app.use((err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    console.error(err);
    res.status(500).json({ error: 'internal_error' });
  });

  return app;
}
