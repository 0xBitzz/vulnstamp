import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  getPrimusRuntimeStatus,
  MAX_ENVELOPE_BYTES,
  mintLiveVulnStamp,
  runTwelvePointAudit
} from './proof.mjs';
import {
  assertSafeAttestationUrl,
  CURATED_VULNS,
  fetchLiveVulnerabilityIntel,
  normalizeVulnIdentifier
} from './sources.mjs';
import { compareRiskSnapshots, evaluateComplianceSla, SLA_POLICIES } from './sla.mjs';
import {
  checkAndReserveRateQuota,
  getQuotaSnapshot,
  issuePowChallenge,
  verifyAndConsumePow
} from './quota.mjs';
import { getStampById, getStorageBackendInfo, listStamps, saveVerifiedStamp } from './store.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const CONTRACTS_DIR = path.join(__dirname, '..', 'contracts');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.sol': 'text/plain; charset=utf-8'
};

export function extractClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) {
    return xff.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || '127.0.0.1';
}

export function sendJson(res, statusCode, data) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY'
  });
  res.end(body);
}

export async function readJsonBody(req, maxBytes = MAX_ENVELOPE_BYTES + 32 * 1024) {
  if (req.body && typeof req.body === 'object') {
    return req.body;
  }
  if (typeof req.body === 'string') {
    if (Buffer.byteLength(req.body, 'utf8') > maxBytes) {
      const err = new Error(`Request payload exceeds ${maxBytes} bytes.`);
      err.statusCode = 413;
      throw err;
    }
    return JSON.parse(req.body || '{}');
  }

  return await new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error(`Request body exceeds ${maxBytes} byte security cap.`);
        err.statusCode = 413;
        req.destroy();
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8').trim();
      if (!text) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(text));
      } catch {
        const err = new Error('Malformed JSON request body.');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

export async function handleHttpRequest(req, res) {
  const method = (req.method || 'GET').toUpperCase();
  const parsedUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const pathname = parsedUrl.pathname;
  const clientIp = extractClientIp(req);

  try {
    // 1. Runtime & SDK health status
    if (method === 'GET' && pathname === '/api/status') {
      const [primus, stamps] = await Promise.all([
        getPrimusRuntimeStatus(),
        listStamps({ limit: 12 })
      ]);
      return sendJson(res, 200, {
        ok: true,
        app: 'VulnStamp',
        tagline: 'Cryptographic Zero-Day Exploitability & Cyber-Insurance SLA Proof Ledger',
        primus,
        storage: getStorageBackendInfo(),
        quota: getQuotaSnapshot(clientIp),
        slaPolicies: Object.values(SLA_POLICIES),
        curatedVulns: CURATED_VULNS,
        recentStampCount: stamps.length
      });
    }

    // 2. Zero-quota live multi-authority CVE / GHSA intelligence + SLA preview
    if (method === 'GET' && pathname === '/api/intel') {
      const vulnId = parsedUrl.searchParams.get('id') || 'CVE-2021-44228';
      const policyId = parsedUrl.searchParams.get('policyId') || 'cyber-insurance-ransomware';
      const exposure = parsedUrl.searchParams.get('exposure') || 'internet-facing';
      const policyLimitUsd = Number(parsedUrl.searchParams.get('policyLimitUsd') || 1000000);
      const noticeStartUtc = parsedUrl.searchParams.get('noticeStartUtc') || null;
      const remediatedAtUtc = parsedUrl.searchParams.get('remediatedAtUtc') || null;

      const intel = await fetchLiveVulnerabilityIntel(vulnId);
      const sla = evaluateComplianceSla({
        policyId,
        cvssScore: intel.normalized.cvssScore,
        cvssSeverity: intel.normalized.cvssSeverity,
        epssScore: intel.normalized.epssScore,
        isCisaKev: intel.normalized.isCisaKev,
        cisaExploitAdd: intel.normalized.cisaExploitAdd,
        cisaActionDue: intel.normalized.cisaActionDue,
        noticeStartUtc,
        remediatedAtUtc,
        exposure,
        policyLimitUsd
      });

      return sendJson(res, 200, {
        ok: true,
        verificationMode: 'LIVE_UNATTESTED_INTEL_PREVIEW',
        cryptographicallyVerified: false,
        intel,
        sla
      });
    }

    // 3. Deterministic SLA & Risk-Drift evaluation endpoint
    if (method === 'POST' && pathname === '/api/sla/evaluate') {
      const body = await readJsonBody(req);
      const sla = evaluateComplianceSla(body || {});
      let drift = null;
      if (body?.baselineSnapshot && body?.currentSnapshot) {
        drift = compareRiskSnapshots(body.baselineSnapshot, body.currentSnapshot);
      }
      return sendJson(res, 200, { ok: true, sla, drift });
    }

    // 4. SSRF guard dry-run / URL check endpoint
    if (method === 'POST' && pathname === '/api/security/check-url') {
      const body = await readJsonBody(req);
      const validUrl = assertSafeAttestationUrl(body?.url);
      return sendJson(res, 200, { ok: true, allowedHost: validUrl.hostname, href: validUrl.href });
    }

    // 5. Issue browser SHA-256 Proof-of-Work challenge
    if (method === 'POST' && pathname === '/api/pow/challenge') {
      const challenge = issuePowChallenge(clientIp);
      return sendJson(res, 200, { ok: true, challenge });
    }

    // 6. List stored verified zkTLS receipts
    if (method === 'GET' && pathname === '/api/stamps') {
      const vulnId = parsedUrl.searchParams.get('vulnId') || null;
      const limit = Number(parsedUrl.searchParams.get('limit') || 30);
      const stamps = await listStamps({ limit, vulnId });
      return sendJson(res, 200, { ok: true, count: stamps.length, stamps });
    }

    // 7. Get single stamp or re-verify stored stamp
    const stampMatch = pathname.match(/^\/api\/stamps\/([a-zA-Z0-9_-]+)(\/verify)?$/);
    if (method === 'GET' && stampMatch) {
      const stampId = stampMatch[1];
      const shouldVerify = Boolean(stampMatch[2]);
      const stamp = await getStampById(stampId);
      if (!stamp) {
        return sendJson(res, 404, { ok: false, error: `Receipt ${stampId} not found.` });
      }
      if (!shouldVerify) {
        return sendJson(res, 200, { ok: true, stamp });
      }
      const audit = await runTwelvePointAudit(stamp);
      return sendJson(res, audit.valid ? 200 : 400, {
        ok: audit.valid,
        stampId,
        audit
      });
    }

    // 8. Mint live Primus zkTLS vulnerability stamp
    if (method === 'POST' && pathname === '/api/stamps/mint') {
      const body = await readJsonBody(req);
      // Validate identifier & source BEFORE consuming PoW / quota
      const norm = normalizeVulnIdentifier(body?.vulnId);

      // Verify PoW challenge first
      verifyAndConsumePow({
        token: body?.powToken,
        nonce: body?.powNonce,
        clientIp
      });

      // CheckPrimus credentials before reserving daily quota
      const status = await getPrimusRuntimeStatus();
      if (!status.readyForLiveAttestation) {
        return sendJson(res, 503, {
          ok: false,
          code: 'PRIMUS_CREDENTIALS_MISSING',
          error:
            'Primus credentials not configured yet. Add PRIMUS_APP_ID and PRIMUS_APP_SECRET from https://dev.primuslabs.xyz to .env to mint live cryptographic zkTLS proofs.'
        });
      }

      const quotaState = checkAndReserveRateQuota(clientIp);
      const minted = await mintLiveVulnStamp({
        vulnId: norm.id,
        sourceKey: body?.sourceKey || 'epss',
        recipient: body?.recipient,
        auditorHandle: body?.auditorHandle,
        policyId: body?.policyId || 'cyber-insurance-ransomware',
        exposure: body?.exposure || 'internet-facing',
        policyLimitUsd: body?.policyLimitUsd ?? 1000000,
        noticeStartUtc: body?.noticeStartUtc || null,
        remediatedAtUtc: body?.remediatedAtUtc || null
      });

      await saveVerifiedStamp(minted);
      return sendJson(res, 201, {
        ok: true,
        stamp: minted,
        quota: quotaState
      });
    }

    // 9. Standalone fail-closed 12-point cryptographic JSON verifier
    if (method === 'POST' && pathname === '/api/proof/verify') {
      const body = await readJsonBody(req);
      const targetPayload = body?.receipt || body;
      const allowOfficialTestSigner = Boolean(body?.allowOfficialTestSigner);
      const allowAnyHttpsHost = Boolean(body?.allowAnyHttpsHost);
      const audit = await runTwelvePointAudit(targetPayload, {
        allowOfficialTestSigner,
        allowAnyHttpsHost
      });
      return sendJson(res, audit.valid ? 200 : 400, {
        ok: audit.valid,
        audit
      });
    }

    // 10. Serve Solidity contract source for developer inspection
    if (method === 'GET' && pathname === '/api/contract') {
      const solPath = path.join(CONTRACTS_DIR, 'VulnStampRegistry.sol');
      const source = fs.existsSync(solPath) ? fs.readFileSync(solPath, 'utf8') : '';
      return sendJson(res, 200, {
        ok: true,
        contractName: 'VulnStampRegistry.sol',
        source
      });
    }

    if (pathname.startsWith('/api/')) {
      return sendJson(res, 404, { ok: false, error: `Unknown API endpoint ${method} ${pathname}` });
    }

    // Static file serving from public/
    let relPath = pathname === '/' ? '/index.html' : pathname;
    const safeRel = path.normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, '');
    let diskPath = path.join(PUBLIC_DIR, safeRel);
    if (!diskPath.startsWith(PUBLIC_DIR)) {
      res.writeHead(403);
      res.end('Forbidden');
      return;
    }
    if (!fs.existsSync(diskPath) || fs.statSync(diskPath).isDirectory()) {
      diskPath = path.join(PUBLIC_DIR, 'index.html');
    }
    if (!fs.existsSync(diskPath)) {
      res.writeHead(404);
      res.end('Frontend assets not built yet');
      return;
    }
    const ext = path.extname(diskPath).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';
    res.writeHead(200, {
      'Content-Type': contentType,
      'X-Content-Type-Options': 'nosniff'
    });
    fs.createReadStream(diskPath).pipe(res);
  } catch (err) {
    const code = Number(err?.statusCode) || 500;
    return sendJson(res, code, {
      ok: false,
      code: err?.code || undefined,
      error: err?.message || 'Internal server error'
    });
  }
}
