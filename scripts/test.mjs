import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  assertSafeAttestationUrl,
  buildSourceSpec,
  normalizeVulnIdentifier
} from '../lib/sources.mjs';
import { compareRiskSnapshots, evaluateComplianceSla } from '../lib/sla.mjs';
import {
  checkAndReserveRateQuota,
  issuePowChallenge,
  resetQuotaForTests,
  verifyAndConsumePow
} from '../lib/quota.mjs';
import { getStampById, listStamps, saveVerifiedStamp } from '../lib/store.mjs';
import {
  PADO_ADDRESS,
  PADO_TEST_ADDRESS,
  runTwelvePointAudit
} from '../lib/proof.mjs';
import { createVulnStampServer } from '../server.mjs';

const tmpLedger = path.join(os.tmpdir(), `vulnstamp-test-${process.pid}.json`);
process.env.VULNSTAMP_LEDGER_PATH = tmpLedger;

const suites = [];
function suite(name, fn) {
  suites.push({ name, fn });
}

function solvePowSync(token, difficulty) {
  const prefix = '0'.repeat(difficulty);
  let nonce = 0;
  while (true) {
    const h = crypto.createHash('sha256').update(`${token}:${nonce}`).digest('hex');
    if (h.startsWith(prefix)) return String(nonce);
    nonce++;
  }
}

// Suite 1: Identifier & Authority Source Specs
suite('1. CVE / GHSA Identifier Normalization & Source Spec Builder', async () => {
  const cve = normalizeVulnIdentifier('cve-2024-3094');
  assert.equal(cve.type, 'CVE');
  assert.equal(cve.id, 'CVE-2024-3094');

  const ghsa = normalizeVulnIdentifier('GHSA-jfh8-c2jp-5v3q');
  assert.equal(ghsa.type, 'GHSA');
  assert.equal(ghsa.id, 'GHSA-jfh8-c2jp-5v3q');

  assert.throws(() => normalizeVulnIdentifier('CVE-1990-12'), /Invalid vulnerability identifier/);
  assert.throws(() => normalizeVulnIdentifier('../etc/passwd'), /Invalid vulnerability identifier/);

  const epssSpec = buildSourceSpec('epss', 'CVE-2021-44228');
  assert.equal(epssSpec.url, 'https://api.first.org/data/v1/epss?cve=CVE-2021-44228');
  assert.equal(epssSpec.headers['Accept-Encoding'], 'identity');
  assert.equal(epssSpec.defaultResolves.length, 4);
});

// Suite 2: SSRF Domain Guard
suite('2. SSRF Authority Allowlist & Private Network Blocking', async () => {
  assert.doesNotThrow(() =>
    assertSafeAttestationUrl('https://api.first.org/data/v1/epss?cve=CVE-2021-44228')
  );
  assert.doesNotThrow(() =>
    assertSafeAttestationUrl('https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-3400')
  );

  const blockedUrls = [
    'http://api.first.org/data/v1/epss',
    'https://localhost/api',
    'https://127.0.0.1/secret',
    'https://169.254.169.254/latest/meta-data/',
    'https://10.0.0.5/internal',
    'https://[::1]/admin',
    'https://api.first.org:8443/data/v1/epss',
    'https://user:pass@api.first.org/data/v1/epss',
    'https://evil.example.com/data/v1/epss'
  ];

  for (const bad of blockedUrls) {
    assert.throws(() => assertSafeAttestationUrl(bad), /SSRF Guard/, `Should block ${bad}`);
  }
});

// Suite 3: Browser SHA-256 Proof-of-Work & Rate Quota Guard
suite('3. Single-Use HMAC SHA-256 Proof-of-Work & Rate Quota Protection', async () => {
  resetQuotaForTests();
  process.env.VULNSTAMP_POW_DIFFICULTY = '3';
  const ch = issuePowChallenge('203.0.113.10');
  assert.equal(ch.difficulty, 3);

  const nonce = solvePowSync(ch.token, ch.difficulty);
  const redeemed = verifyAndConsumePow({
    token: ch.token,
    nonce,
    clientIp: '203.0.113.10'
  });
  assert.ok(redeemed.digest.startsWith('000'));

  // Replay of same challenge must fail with 429
  assert.throws(
    () => verifyAndConsumePow({ token: ch.token, nonce, clientIp: '203.0.113.10' }),
    /already redeemed/
  );

  // Wrong IP must fail
  const ch2 = issuePowChallenge('203.0.113.10');
  const nonce2 = solvePowSync(ch2.token, ch2.difficulty);
  assert.throws(
    () => verifyAndConsumePow({ token: ch2.token, nonce: nonce2, clientIp: '198.51.100.9' }),
    /IP binding mismatch/
  );

  // Cooldown guard
  checkAndReserveRateQuota('203.0.113.55');
  assert.throws(() => checkAndReserveRateQuota('203.0.113.55'), /Rate guard active/);
});

// Suite 4: Cyber-Insurance & CISA BOD 22-01 SLA Engine
suite('4. Cyber-Insurance & Regulatory Remediation SLA Verdict Math', async () => {
  // Breached KEV under Ransomware Rider (48h window, 10 days elapsed -> 100% exclusion)
  const breached = evaluateComplianceSla({
    policyId: 'cyber-insurance-ransomware',
    cvssScore: 10.0,
    epssScore: 0.97,
    isCisaKev: true,
    noticeStartUtc: '2026-12-01T00:00:00.000Z',
    evaluatedAtUtc: '2026-12-11T00:00:00.000Z',
    policyLimitUsd: 2000000
  });
  assert.equal(breached.breached, true);
  assert.equal(breached.verdict, 'SLA_BREACHED');
  assert.equal(breached.mandatedWindowHours, 48);
  assert.equal(breached.insurance.haircutPct, 100);
  assert.equal(breached.insurance.eligiblePayoutUsd, 0);

  // Compensating WAF control reduces haircut penalty
  const wafMitigated = evaluateComplianceSla({
    policyId: 'cyber-insurance-ransomware',
    cvssScore: 10.0,
    epssScore: 0.97,
    isCisaKev: true,
    exposure: 'compensating-control',
    noticeStartUtc: '2026-12-01T00:00:00.000Z',
    evaluatedAtUtc: '2026-12-11T00:00:00.000Z',
    policyLimitUsd: 2000000
  });
  assert.equal(wafMitigated.insurance.haircutPct, 60);
  assert.equal(wafMitigated.insurance.eligiblePayoutUsd, 800000);

  // Compliant patched within 24h
  const compliant = evaluateComplianceSla({
    policyId: 'cyber-insurance-ransomware',
    cvssScore: 9.8,
    isCisaKev: true,
    noticeStartUtc: '2026-12-01T00:00:00.000Z',
    remediatedAtUtc: '2026-12-01T18:00:00.000Z',
    policyLimitUsd: 1000000
  });
  assert.equal(compliant.breached, false);
  assert.equal(compliant.verdict, 'COMPLIANT_PATCHED');
  assert.equal(compliant.insurance.eligiblePayoutUsd, 1000000);
});

// Suite 5: Retroactive Risk-Drift Comparison
suite('5. Retroactive CVSS / EPSS / CISA KEV Drift Detection', async () => {
  const drift = compareRiskSnapshots(
    { cvssScore: 6.5, epssScore: 0.008, isCisaKev: false },
    { cvssScore: 9.8, epssScore: 0.942, isCisaKev: true }
  );
  assert.equal(drift.driftDetected, true);
  assert.equal(drift.kevEscalated, true);
  assert.ok(drift.driftFlags.includes('ADDED_TO_CISA_KEV_AFTER_BASELINE'));
  assert.ok(drift.driftFlags.includes('EPSS_SURGE_DETECTED'));
  assert.ok(drift.driftFlags.includes('RETROACTIVE_CVSS_REVISION'));
});

// Suite 6: Official Primus Signed Fixture 12/12 Cryptographic Verification
suite('6. 12-Point secp256k1 ECDSA Recovery on Official Primus Fixture', async () => {
  const raw = fs.readFileSync(
    path.join(process.cwd(), 'public/official-primus-fixture.json'),
    'utf8'
  );
  const fixture = JSON.parse(raw);
  const audit = await runTwelvePointAudit(fixture, {
    allowOfficialTestSigner: true,
    allowAnyHttpsHost: true
  });
  assert.equal(audit.valid, true, `Expected 12/12 PASS, got ${JSON.stringify(audit.checks)}`);
  assert.equal(audit.passedCount, 12);
  assert.equal(audit.recoveredSigner.toLowerCase(), PADO_TEST_ADDRESS.toLowerCase());
});

// Suite 7: Fail-Closed Mutation & Forgery Detection
suite('7. Fail-Closed Rejection on Signature, URL, Data & Trust-Domain Tampering', async () => {
  const raw = fs.readFileSync(
    path.join(process.cwd(), 'public/official-primus-fixture.json'),
    'utf8'
  );
  const base = JSON.parse(raw);

  // 7a. Test fixture must be REJECTED in strict production mode (wrong trust domain + unpinned host)
  const prodModeAudit = await runTwelvePointAudit(base, {
    allowOfficialTestSigner: false,
    allowAnyHttpsHost: false
  });
  assert.equal(prodModeAudit.valid, false);

  // 7b. Mutate 1 hex nibble in signature
  const mutatedSig = structuredClone(base);
  const s = mutatedSig.attestation.signatures[0];
  mutatedSig.attestation.signatures[0] =
    s.slice(0, 18) + (s[18] === 'a' ? 'b' : 'a') + s.slice(19);
  const sigAudit = await runTwelvePointAudit(mutatedSig, {
    allowOfficialTestSigner: true,
    allowAnyHttpsHost: true
  });
  assert.equal(sigAudit.valid, false);

  // 7c. Mutate attested request URL
  const mutatedUrl = structuredClone(base);
  mutatedUrl.attestation.request.url = 'https://api.first.org/data/v1/epss?cve=CVE-2021-44228';
  const urlAudit = await runTwelvePointAudit(mutatedUrl, {
    allowOfficialTestSigner: true,
    allowAnyHttpsHost: true
  });
  assert.equal(urlAudit.valid, false);

  // 7d. Mutate timestamp
  const mutatedTs = structuredClone(base);
  mutatedTs.attestation.timestamp = Number(mutatedTs.attestation.timestamp) + 1000;
  const tsAudit = await runTwelvePointAudit(mutatedTs, {
    allowOfficialTestSigner: true,
    allowAnyHttpsHost: true
  });
  assert.equal(tsAudit.valid, false);
});

// Suite 8: Durable Ledger & Anti-Replay Lock
suite('8. Durable Receipt Storage & HTTP 409 Anti-Replay Digest Lock', async () => {
  if (fs.existsSync(tmpLedger)) fs.unlinkSync(tmpLedger);
  const sampleRecord = {
    stampId: 'vs_test_0001',
    vulnId: 'CVE-2021-44228',
    sourceKey: 'epss',
    evidenceDigest: 'deadbeef'.repeat(8),
    mintedAtUtc: new Date().toISOString()
  };

  await saveVerifiedStamp(sampleRecord);
  const fetched = await getStampById('vs_test_0001');
  assert.equal(fetched.vulnId, 'CVE-2021-44228');

  const listed = await listStamps({ vulnId: 'CVE-2021-44228' });
  assert.equal(listed.length, 1);

  // Re-submitting identical evidenceDigest under a new stampId must fail with 409
  await assert.rejects(
    () =>
      saveVerifiedStamp({
        ...sampleRecord,
        stampId: 'vs_test_0002'
      }),
    (err) => err.statusCode === 409 && /Anti-Replay Lock/.test(err.message)
  );
});

// Suite 9: End-to-End HTTP API & Static Asset Server Verification
suite('9. End-to-End HTTP Server, Live CVE Intel & Verifier API Endpoints', async () => {
  const server = createVulnStampServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    // Health endpoint
    const statusRes = await fetch(`${base}/api/status`);
    assert.equal(statusRes.status, 200);
    const statusJson = await statusRes.json();
    assert.equal(statusJson.ok, true);
    assert.equal(statusJson.primus.sdkInstalled, true);
    assert.equal(statusJson.primus.padoVerifierAddress, PADO_ADDRESS);

    // Static UI
    const htmlRes = await fetch(`${base}/`);
    assert.equal(htmlRes.status, 200);
    const htmlText = await htmlRes.text();
    assert.ok(htmlText.includes('VulnStamp'));

    // Solidity contract endpoint
    const solRes = await fetch(`${base}/api/contract`);
    assert.equal(solRes.status, 200);
    const solJson = await solRes.json();
    assert.ok(solJson.source.includes('contract VulnStampRegistry'));

    // Live CVE intelligence endpoint
    const intelRes = await fetch(`${base}/api/intel?id=CVE-2021-44228`);
    assert.equal(intelRes.status, 200);
    const intelJson = await intelRes.json();
    assert.equal(intelJson.ok, true);
    assert.equal(intelJson.cryptographicallyVerified, false);
    assert.equal(intelJson.intel.vulnId, 'CVE-2021-44228');
    assert.ok(intelJson.intel.normalized.epssScore > 0.5);

    // Standalone verifier 200 OK on valid official signed fixture
    const fixture = JSON.parse(
      fs.readFileSync(path.join(process.cwd(), 'public/official-primus-fixture.json'), 'utf8')
    );
    const verifyOkRes = await fetch(`${base}/api/proof/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        receipt: fixture,
        allowOfficialTestSigner: true,
        allowAnyHttpsHost: true
      })
    });
    assert.equal(verifyOkRes.status, 200);

    // Standalone verifier 400 Fail-Closed on forged signature
    const forged = structuredClone(fixture);
    forged.attestation.signatures[0] = '0x' + '11'.repeat(64) + '1b';
    const verifyFailRes = await fetch(`${base}/api/proof/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        receipt: forged,
        allowOfficialTestSigner: true,
        allowAnyHttpsHost: true
      })
    });
    assert.equal(verifyFailRes.status, 400);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    if (fs.existsSync(tmpLedger)) fs.unlinkSync(tmpLedger);
  }
});

let passed = 0;
console.log('\n🛡️  VulnStamp Automated Security & Cryptographic Test Runner\n');
for (const s of suites) {
  try {
    await s.fn();
    passed++;
    console.log(`  PASS  ${s.name}`);
  } catch (err) {
    console.error(`  FAIL  ${s.name}`);
    console.error('       ', err);
    process.exit(1);
  }
}
console.log(`\n✅ All ${passed}/${suites.length} test suites passed.\n`);
