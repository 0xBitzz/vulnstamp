import http from 'node:http';
import { loadLocalEnv } from './lib/env.mjs';
import { handleHttpRequest } from './lib/http-router.mjs';

loadLocalEnv();

const PORT = Number(process.env.PORT) || 3000;

export function createVulnStampServer() {
  return http.createServer((req, res) => {
    void handleHttpRequest(req, res);
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const server = createVulnStampServer();
  server.listen(PORT, () => {
    console.log(`\n🛡️  VulnStamp — Primus zkTLS Exploitability & SLA Proof Ledger`);
    console.log(`   Local URL: http://localhost:${PORT}`);
    console.log(`   Health:    http://localhost:${PORT}/api/status\n`);
  });
}
