import { createApp } from './app';
import { config } from './config';
import { startMcpServer } from './mcp/server';

const app = createApp();

app.listen(config.port, () => {
  console.log(`Acme Invoices API listening on :${config.port}`);
});

if (process.env.MCP_ENABLED !== 'false') {
  startMcpServer();
}
