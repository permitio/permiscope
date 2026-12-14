import 'dotenv/config';

export const PORT = Number(process.env.PORT ?? 4000);
export const MCP_PORT = Number(process.env.MCP_PORT ?? 3333);
export const BILLING_PROXY_PORT = Number(process.env.BILLING_PROXY_PORT ?? 3334);

export const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';

export const APP_URL = process.env.APP_URL ?? 'http://localhost:5173';
export const PUBLIC_URL = process.env.PUBLIC_URL ?? 'http://localhost:4000';
export const POLICY_SERVICE_URL = process.env.POLICY_SERVICE_URL ?? 'http://policy.internal:8181';
export const BILLING_API_URL = process.env.BILLING_API_URL ?? 'https://billing.internal.acme-invoices.com';
export const AUTH_SERVER_URL = process.env.AUTH_SERVER_URL ?? 'https://auth.acme-invoices.com';

export const SMTP_URL = process.env.SMTP_URL ?? 'smtp://localhost:1025';
export const MAIL_FROM = process.env.MAIL_FROM ?? 'Acme Invoices <billing@acme-invoices.com>';
export const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID ?? '';
export const GOOGLE_CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET ?? '';
