import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadLocalEnv } from './lib/env.mjs';
import { handleHttpRequest } from './lib/http-router.mjs';

loadLocalEnv();

const PORT = Number(process.env.PORT) || 3000;

export function createVulnStampServer() {
  return http.createServer((req, res) => {
    void handleHttpRequest(req, res);
  });
}

const server = createVulnStampServer();

const isMain =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (!process.env.VERCEL && isMain) {
  server.listen(PORT, () => {
    console.log(`\n🛡️  VulnStamp — Primus zkTLS Exploitability & SLA Proof Ledger`);
    console.log(`   Local URL: http://localhost:${PORT}`);
    console.log(`   Health:    http://localhost:${PORT}/api/status\n`);
  });
}

export default server;
