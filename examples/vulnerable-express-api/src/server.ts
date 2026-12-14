import { createApp } from './app';
import { PORT } from './config';
import { startBillingProxy } from './mcp/billing-proxy';
import { startMcpServer } from './mcp/server';

const app = createApp();

app.listen(PORT, () => {
  console.log(`Acme Invoices API listening on :${PORT}`);
});

if (process.env.MCP_ENABLED !== 'false') {
  startMcpServer();
  startBillingProxy();
}
