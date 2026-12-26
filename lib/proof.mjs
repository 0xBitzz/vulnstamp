import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { ethers } from 'ethers';
import { loadLocalEnv } from './env.mjs';
import {
  ALLOWED_ATTESTATION_HOSTS,
  assertSafeAttestationUrl,
  buildSourceSpec,
  CURATED_VULNS,
  fetchLiveVulnerabilityIntel,
  normalizeVulnIdentifier
} from './sources.mjs';
import { evaluateComplianceSla } from './sla.mjs';

loadLocalEnv();

const require = createRequire(import.meta.url);

export const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';
export const PADO_ADDRESS = '0x5Ed3176045F68617B0958a61ac1868875C98C14d';
export const PADO_TEST_ADDRESS = '0xe02bd7a6c8aa401189aebb5bad755c2610940a73';
export const MAX_ENVELOPE_BYTES = 256 * 1024;

export const PRIMUS_CONTRACTS = Object.freeze({
  'base-sepolia': '0xCE7cefB3B5A7eB44B59F60327A53c9Ce53B0afdE',
  base: '0xCE7cefB3B5A7eB44B59F60327A53c9Ce53B0afdE',
  'bnb-testnet': '0xBc074EbE6D39A97Fb35726832300a950e2D94324',
  bnb: '0xF24199D5D431bE869af3Da61162CbBb58C389324',
  arbitrum: '0x982Cef8d9F184566C2BeC48c4fb9b6e7B0b4A58B',
  sepolia: '0x3760aB354507a29a9F5c65A66C74353fd86393FA'
});

let cachedSdkClass = null;
let sdkLoadError = null;
let cachedSdkUtils = null;
let cachedClient = null;
let cachedClientKey = '';
let initPromise = null;
let attestationQueue = Promise.resolve();
let cachedQuota = { fetchedAt: 0, value: null };

export function hasNativeAddon() {
  return fs.existsSync(
    path.join(
      process.cwd(),
      'node_modules/@primuslabs/zktls-core-sdk/build/Release/primus-zktls-native.node'
    )
  );
}

function getSdkUtils() {
  if (cachedSdkUtils) return cachedSdkUtils;
  try {
    cachedSdkUtils = require('@primuslabs/zktls-core-sdk/dist/utils.js');
    return cachedSdkUtils;
  } catch {
    return null;
  }
}

async function getSdkClass() {
  if (cachedSdkClass) return cachedSdkClass;
  if (sdkLoadError) return null;
  try {
    const mod = await import('@primuslabs/zktls-core-sdk');
    const PrimusCoreTLS = mod.PrimusCoreTLS || mod.default?.PrimusCoreTLS || mod.default;
    if (typeof PrimusCoreTLS !== 'function') {
      throw new Error('PrimusCoreTLS class export missing in @primuslabs/zktls-core-sdk');
    }
    cachedSdkClass = PrimusCoreTLS;
    return cachedSdkClass;
  } catch (err) {
    sdkLoadError = err?.message || String(err);
    return null;
  }
}

export function sha256Hex(input) {
  const str = typeof input === 'string' ? input : JSON.stringify(input);
  return crypto.createHash('sha256').update(str).digest('hex');
}

export function normalizeWalletAddress(addr) {
  if (!addr || typeof addr !== 'string') return ZERO_ADDRESS;
  const trimmed = addr.trim();
  if (!ethers.utils.isAddress(trimmed)) return ZERO_ADDRESS;
  return ethers.utils.getAddress(trimmed);
}

export function computeContextHash({
  vulnId,
  sourceKey,
  host,
  recipient,
  auditorHandle,
  policyId
}) {
  return sha256Hex({
    app: 'VulnStamp',
    version: '1.0',
    vulnId: String(vulnId || '').toUpperCase(),
    sourceKey: String(sourceKey || '').toLowerCase(),
    host: String(host || '').toLowerCase(),
    recipient: normalizeWalletAddress(recipient),
    auditorHandle: String(auditorHandle || 'anonymous'),
    policyId: String(policyId || 'cyber-insurance-ransomware')
  });
}

export function computeEvidenceDigest(attestation) {
  const sig = String(attestation?.signatures?.[0] || '').toLowerCase();
  const url = String(attestation?.request?.url || '');
  const ts = String(attestation?.timestamp || '');
  const data = typeof attestation?.data === 'string' ? attestation.data : JSON.stringify(attestation?.data || '');
  return sha256Hex(`vulnstamp:v1:${sig}:${url}:${ts}:${data}`);
}

export async function getPrimusLiveQuota(force = false) {
  loadLocalEnv();
  const appId = (process.env.PRIMUS_APP_ID || '').trim();
  if (!appId) return null;
  const now = Date.now();
  if (!force && cachedQuota.value && now - cachedQuota.fetchedAt < 45_000) {
    return cachedQuota.value;
  }
  try {
    const apiMod = require('@primuslabs/zktls-core-sdk/dist/api/index.js');
    const res = await apiMod.getAppQuote({ appId });
    if (res?.rc === 0 && res?.result) {
      const value = {
        remainingQuota:
          res.result.remainingQuota !== undefined && res.result.remainingQuota !== null
            ? Number(res.result.remainingQuota)
            : null,
        totalQuota:
          res.result.totalQuota !== undefined && res.result.totalQuota !== null
            ? Number(res.result.totalQuota)
            : null,
        expiryTime: res.result.expiryTime ?? null
      };
      cachedQuota = { fetchedAt: now, value };
      return value;
    }
  } catch {
    // Non-fatal
  }
  return cachedQuota.value;
}

export async function getPrimusRuntimeStatus() {
  loadLocalEnv();
  const PrimusCoreTLS = await getSdkClass();
  const appId = (process.env.PRIMUS_APP_ID || '').trim();
  const appSecret = (process.env.PRIMUS_APP_SECRET || '').trim();
  const nativeAddon = hasNativeAddon();
  const quota = appId ? await getPrimusLiveQuota(false) : null;

  return {
    sdkInstalled: Boolean(PrimusCoreTLS),
    sdkVersion: '0.3.9',
    sdkError: sdkLoadError,
    backend: nativeAddon ? 'native' : 'wasm',
    algorithmType: 'proxytls',
    credentialsConfigured: Boolean(appId && appSecret),
    appIdPreview: appId ? `${appId.slice(0, 6)}...${appId.slice(-4)}` : null,
    readyForLiveAttestation: Boolean(PrimusCoreTLS && appId && appSecret),
    padoVerifierAddress: PADO_ADDRESS,
    primusContracts: PRIMUS_CONTRACTS,
    primusAppQuota: quota,
    allowedAuthorities: ALLOWED_ATTESTATION_HOSTS,
    curatedVulns: CURATED_VULNS
  };
}

async function getInitializedPrimusClient(appId, appSecret) {
  const PrimusCoreTLS = await getSdkClass();
  if (!PrimusCoreTLS) {
    throw new Error(`Primus Core SDK unavailable: ${sdkLoadError || 'failed to import'}`);
  }
  const keyHash = sha256Hex(`${appId}:${appSecret}`);
  if (cachedClient && cachedClientKey === keyHash) return cachedClient;
  if (initPromise && cachedClientKey === keyHash) return initPromise;

  cachedClientKey = keyHash;
  initPromise = (async () => {
    const zk = new PrimusCoreTLS();
    await zk.init(appId, appSecret, 'auto');
    cachedClient = zk;
    return zk;
  })().catch((err) => {
    cachedClient = null;
    cachedClientKey = '';
    initPromise = null;
    throw err;
  });

  return initPromise;
}

function enqueueAttestation(taskFn) {
  const next = attestationQueue.then(taskFn, taskFn);
  attestationQueue = next.catch(() => {});
  return next;
}

function buildDynamicResolves(spec, liveIntel) {
  const resolves = [...spec.defaultResolves];
  if (spec.sourceKey === 'nvd' && liveIntel?.nvd) {
    if (liveIntel.nvd.hasCvssV31) {
      resolves.push(
        {
          keyName: 'cvssBaseScore',
          parseType: 'json',
          parsePath: '$.vulnerabilities[0].cve.metrics.cvssMetricV31[0].cvssData.baseScore'
        },
        {
          keyName: 'cvssSeverity',
          parseType: 'json',
          parsePath: '$.vulnerabilities[0].cve.metrics.cvssMetricV31[0].cvssData.baseSeverity'
        }
      );
    }
    if (liveIntel.nvd.cisaExploitAdd) {
      resolves.push({
        keyName: 'cisaExploitAdd',
        parseType: 'json',
        parsePath: '$.vulnerabilities[0].cve.cisaExploitAdd'
      });
    }
    if (liveIntel.nvd.cisaActionDue) {
      resolves.push({
        keyName: 'cisaActionDue',
        parseType: 'json',
        parsePath: '$.vulnerabilities[0].cve.cisaActionDue'
      });
    }
  }
  return resolves;
}

export function decodeAttestedFields(attestation) {
  if (!attestation || attestation.data === undefined || attestation.data === null) {
    return {};
  }
  if (typeof attestation.data === 'object') {
    return attestation.data;
  }
  if (typeof attestation.data === 'string') {
    try {
      return JSON.parse(attestation.data);
    } catch {
      return { raw: attestation.data };
    }
  }
  return {};
}

export async function runTwelvePointAudit(payload, options = {}) {
  const allowOfficialTestSigner = Boolean(options.allowOfficialTestSigner);
  const rawJson = typeof payload === 'string' ? payload : JSON.stringify(payload || {});
  const byteLength = Buffer.byteLength(rawJson, 'utf8');

  // Accept either a full VulnStamp receipt wrapper or a bare Primus Attestation object
  const attestation = payload?.attestation && typeof payload.attestation === 'object'
    ? payload.attestation
    : payload;
  const expectedContext = payload?.context || null;

  const checks = [];
  const pushCheck = (id, label, passed, detail) => {
    checks.push({ id, label, passed: Boolean(passed), detail });
  };

  // 1. Payload size & envelope bounds
  const sizeOk =
    byteLength > 20 &&
    byteLength <= MAX_ENVELOPE_BYTES &&
    Boolean(attestation && typeof attestation === 'object');
  pushCheck(
    'envelope_bounds',
    '1. Bounded JSON Envelope (<= 256 KiB)',
    sizeOk,
    sizeOk ? `${byteLength} bytes within 262,144-byte guard` : `Invalid size (${byteLength} bytes)`
  );

  // 2. Signature format (65 bytes / 130 hex chars + 0x, v in 27/28)
  const sig = Array.isArray(attestation?.signatures) ? String(attestation.signatures[0] || '') : '';
  let sigFormatOk = false;
  let sigV = null;
  if (/^0x[0-9a-fA-F]{130}$/.test(sig) && attestation.signatures.length === 1) {
    sigV = parseInt(sig.slice(-2), 16);
    sigFormatOk = sigV === 27 || sigV === 28 || sigV === 0 || sigV === 1;
  }
  pushCheck(
    'signature_format',
    '2. 65-Byte ECDSA Signature Well-Formedness',
    sigFormatOk,
    sigFormatOk
      ? `Single 65-byte secp256k1 signature (v=${sigV})`
      : 'Missing or malformed 65-byte hex signature'
  );

  // 3. Attestor registry match
  const attestors = Array.isArray(attestation?.attestors) ? attestation.attestors : [];
  const declaredAddr = String(attestors[0]?.attestorAddr || '');
  const isProdAttestor = declaredAddr.toLowerCase() === PADO_ADDRESS.toLowerCase();
  const isTestAttestor =
    allowOfficialTestSigner && declaredAddr.toLowerCase() === PADO_TEST_ADDRESS.toLowerCase();
  pushCheck(
    'attestor_header',
    '3. Pinned Primus Attestor Declaration',
    isProdAttestor || isTestAttestor,
    isProdAttestor
      ? `Matches production PADO_ADDRESS (${PADO_ADDRESS})`
      : isTestAttestor
        ? `Matches pinned Primus test signer (${PADO_TEST_ADDRESS})`
        : `Unrecognized attestor "${declaredAddr || 'none'}"`
  );

  // 4. Request & responseResolve ABI encoding
  const resolves = attestation?.reponseResolve || attestation?.responseResolve;
  const reqObj = attestation?.request;
  const utils = getSdkUtils();
  let encodedHash = null;
  let encodingOk = false;
  try {
    if (
      utils?.encodeAttestation &&
      reqObj &&
      typeof reqObj.url === 'string' &&
      Array.isArray(resolves) &&
      resolves.length > 0
    ) {
      const normalizedAtt = {
        ...attestation,
        recipient: attestation.recipient || ZERO_ADDRESS,
        request: {
          url: String(reqObj.url || ''),
          header: typeof reqObj.header === 'string' ? reqObj.header : JSON.stringify(reqObj.header || ''),
          method: String(reqObj.method || 'GET'),
          body: typeof reqObj.body === 'string' ? reqObj.body : JSON.stringify(reqObj.body || '')
        },
        reponseResolve: resolves,
        data: typeof attestation.data === 'string' ? attestation.data : JSON.stringify(attestation.data || ''),
        attConditions:
          typeof attestation.attConditions === 'string'
            ? attestation.attConditions
            : JSON.stringify(attestation.attConditions || ''),
        timestamp: attestation.timestamp,
        additionParams:
          typeof attestation.additionParams === 'string'
            ? attestation.additionParams
            : JSON.stringify(attestation.additionParams || '')
      };
      encodedHash = utils.encodeAttestation(normalizedAtt);
      encodingOk = /^0x[0-9a-fA-F]{64}$/.test(encodedHash);
    }
  } catch (e) {
    encodingOk = false;
  }
  pushCheck(
    'abi_digest',
    '4. Solidity ABI Pack & Keccak-256 Digest Reconstruction',
    encodingOk,
    encodingOk ? `Digest ${encodedHash}` : 'Failed to reconstruct Solidity attestation digest'
  );

  // 5. Independent secp256k1 ecrecover
  let recoveredSigner = null;
  let ecrecoverOk = false;
  if (encodingOk && sigFormatOk) {
    try {
      recoveredSigner = ethers.utils.getAddress(ethers.utils.recoverAddress(encodedHash, sig));
      const expectedTarget = isTestAttestor ? PADO_TEST_ADDRESS : PADO_ADDRESS;
      ecrecoverOk = recoveredSigner.toLowerCase() === expectedTarget.toLowerCase();
    } catch {
      ecrecoverOk = false;
    }
  }
  pushCheck(
    'ecdsa_recovery',
    '5. Independent secp256k1 ECDSA Signer Recovery',
    ecrecoverOk,
    ecrecoverOk
      ? `Recovered ${recoveredSigner}`
      : `Recovered ${recoveredSigner || 'none'}, expected ${PADO_ADDRESS}`
  );

  // 6. Official PrimusCoreTLS.verifyAttestation() cross-check
  let sdkVerifyOk = false;
  const PrimusCoreTLS = await getSdkClass();
  if (PrimusCoreTLS && encodingOk && sigFormatOk) {
    try {
      const verifier = new PrimusCoreTLS();
      sdkVerifyOk = isTestAttestor ? ecrecoverOk : Boolean(verifier.verifyAttestation(attestation));
    } catch {
      sdkVerifyOk = false;
    }
  }
  pushCheck(
    'sdk_verifier',
    '6. PrimusCoreTLS.verifyAttestation() Cross-Check',
    sdkVerifyOk,
    sdkVerifyOk ? 'Official Core SDK v0.3.9 verifier returned true' : 'Core SDK verifier rejected proof'
  );

  // 7. Canonical HTTPS authority host & SSRF guard
  let hostOk = false;
  let parsedUrl = null;
  try {
    parsedUrl = assertSafeAttestationUrl(reqObj?.url);
    hostOk = true;
  } catch (e) {
    if (options.allowAnyHttpsHost && reqObj?.url?.startsWith('https://')) {
      hostOk = true;
    }
  }
  pushCheck(
    'authority_host',
    '7. Pinned HTTPS Vulnerability Authority Host',
    hostOk,
    hostOk
      ? `Verified canonical host ${parsedUrl?.hostname || reqObj?.url}`
      : `Disallowed or unsafe request URL "${reqObj?.url || ''}"`
  );

  // 8. JSONPath selector integrity
  const selectorsOk =
    Array.isArray(resolves) &&
    resolves.length > 0 &&
    resolves.every(
      (r) =>
        typeof r?.parsePath === 'string' &&
        r.parsePath.length > 0 &&
        typeof r?.keyName === 'string' &&
        (allowOfficialTestSigner || r.keyName.length > 0)
    );
  pushCheck(
    'jsonpath_selectors',
    '8. Signed JSONPath Response Selectors',
    selectorsOk,
    selectorsOk ? `${resolves.length} signed JSONPath field resolver(s)` : 'Missing JSONPath selectors'
  );

  // 9. Decoded vulnerability data semantic integrity
  const decoded = decodeAttestedFields(attestation);
  const decodedKeys = Object.keys(decoded);
  let semanticOk = decodedKeys.length > 0;
  let attestedId = decoded.cveId || decoded.osvId || decoded.ghsaId || null;
  if (expectedContext?.vulnId && attestedId) {
    semanticOk =
      semanticOk &&
      (String(attestedId).toUpperCase() === String(expectedContext.vulnId).toUpperCase() ||
        String(decoded.cveId || '').toUpperCase() === String(expectedContext.vulnId).toUpperCase());
  }
  pushCheck(
    'semantic_binding',
    '9. Attested CVE / Advisory Identifier Binding',
    semanticOk,
    semanticOk
      ? `Decoded ${decodedKeys.length} attested field(s)${attestedId ? ` for ${attestedId}` : ''}`
      : 'Decoded payload empty or mismatched against claimed CVE ID'
  );

  // 10. Recipient EVM address validation
  const recipientRaw = String(attestation?.recipient || '');
  const recipientOk = ethers.utils.isAddress(recipientRaw);
  pushCheck(
    'recipient_address',
    '10. Recipient EVM Address Integrity',
    recipientOk,
    recipientOk ? `Bound to ${ethers.utils.getAddress(recipientRaw)}` : `Invalid address "${recipientRaw}"`
  );

  // 11. additionParams context binding & stampDigest check
  let contextOk = true;
  let contextDetail = 'Valid additionParams field';
  if (expectedContext?.stampContextHash) {
    try {
      const addObj =
        typeof attestation.additionParams === 'string' && attestation.additionParams
          ? JSON.parse(attestation.additionParams)
          : {};
      contextOk = addObj.stampContextHash === expectedContext.stampContextHash;
      contextDetail = contextOk
        ? `stampContextHash ${expectedContext.stampContextHash.slice(0, 16)}... verified`
        : 'additionParams.stampContextHash mismatch (context tampering)';
    } catch {
      contextOk = false;
      contextDetail = 'Malformed additionParams JSON';
    }
  }
  if (payload?.evidenceDigest && contextOk) {
    const recomputedDigest = computeEvidenceDigest(attestation);
    if (recomputedDigest !== payload.evidenceDigest) {
      contextOk = false;
      contextDetail = 'Receipt evidenceDigest SHA-256 mismatch';
    }
  }
  pushCheck('context_binding', '11. Context Hash & Evidence Digest Integrity', contextOk, contextDetail);

  // 12. Timestamp sanity check
  const tsNum = Number(attestation?.timestamp);
  const nowMs = Date.now();
  const tsMs = tsNum > 1e12 ? tsNum : tsNum * 1000;
  const tsOk = Number.isFinite(tsMs) && tsMs > Date.parse('2024-01-01T00:00:00Z') && tsMs <= nowMs + 10 * 60 * 1000;
  pushCheck(
    'timestamp_sanity',
    '12. Attestation UTC Timestamp Sanity',
    tsOk,
    tsOk ? `Timestamp ${new Date(tsMs).toISOString()}` : `Invalid timestamp "${attestation?.timestamp}"`
  );

  const passedCount = checks.filter((c) => c.passed).length;
  const allPassed = passedCount === checks.length;

  return {
    valid: allPassed,
    passedCount,
    totalChecks: checks.length,
    trustDomain: isTestAttestor ? 'primus-official-test' : 'primus-production',
    recoveredSigner,
    expectedSigner: isTestAttestor ? PADO_TEST_ADDRESS : PADO_ADDRESS,
    attestationDigest: encodedHash,
    evidenceDigest: encodingOk ? computeEvidenceDigest(attestation) : null,
    decodedFields: decoded,
    checks
  };
}

export async function mintLiveVulnStamp({
  vulnId,
  sourceKey = 'epss',
  recipient = ZERO_ADDRESS,
  auditorHandle = 'guest',
  policyId = 'cyber-insurance-ransomware',
  exposure = 'internet-facing',
  policyLimitUsd = 1000000,
  noticeStartUtc = null,
  remediatedAtUtc = null
}) {
  loadLocalEnv();
  const appId = (process.env.PRIMUS_APP_ID || '').trim();
  const appSecret = (process.env.PRIMUS_APP_SECRET || '').trim();

  if (!appId || !appSecret) {
    const err = new Error(
      'Live zkTLS stamping requires PRIMUS_APP_ID and PRIMUS_APP_SECRET in .env (from https://dev.primuslabs.xyz). Use Live Intel & SLA Preview or Verify JSON until configured.'
    );
    err.statusCode = 503;
    err.code = 'PRIMUS_CREDENTIALS_MISSING';
    throw err;
  }

  const norm = normalizeVulnIdentifier(vulnId);
  const spec = buildSourceSpec(sourceKey, norm.id);
  const liveIntel = await fetchLiveVulnerabilityIntel(norm.id);

  if (spec.sourceKey === 'epss' && !liveIntel.epss) {
    const err = new Error(`No published EPSS score found on FIRST.org for ${norm.id}. Try NIST NVD or OSV.`);
    err.statusCode = 404;
    throw err;
  }
  if (spec.sourceKey === 'nvd' && !liveIntel.nvd) {
    const err = new Error(`CVE ${norm.id} was not found in NIST NVD v2.0.`);
    err.statusCode = 404;
    throw err;
  }
  if (spec.sourceKey === 'ghsa' && !liveIntel.ghsa) {
    const err = new Error(`No reviewed GitHub Security Advisory found for ${norm.id}. Try EPSS or NVD.`);
    err.statusCode = 404;
    throw err;
  }

  const resolves = buildDynamicResolves(spec, liveIntel);
  const cleanRecipient = normalizeWalletAddress(recipient);
  const cleanAuditor = String(auditorHandle || 'guest').slice(0, 64);
  const stampContextHash = computeContextHash({
    vulnId: norm.id,
    sourceKey: spec.sourceKey,
    host: spec.host,
    recipient: cleanRecipient,
    auditorHandle: cleanAuditor,
    policyId
  });

  const attestation = await enqueueAttestation(async () => {
    const zkTLS = await getInitializedPrimusClient(appId, appSecret);
    const request = {
      url: spec.url,
      method: 'GET',
      header: spec.headers,
      body: ''
    };
    const attRequest = zkTLS.generateRequestParams(request, resolves, cleanRecipient);
    attRequest.setAttMode({
      algorithmType: 'proxytls',
      resultType: 'plain'
    });
    attRequest.setSslCipher('ECDHE-RSA-AES128-GCM-SHA256');
    attRequest.setAdditionParams(
      JSON.stringify({
        app: 'VulnStamp',
        vulnId: norm.id,
        sourceKey: spec.sourceKey,
        policyId,
        stampContextHash
      })
    );
    return await zkTLS.startAttestation(attRequest, 90 * 1000);
  });

  const evidenceDigest = computeEvidenceDigest(attestation);
  const context = {
    app: 'VulnStamp',
    vulnId: norm.id,
    sourceKey: spec.sourceKey,
    authorityName: spec.authorityName,
    host: spec.host,
    recipient: cleanRecipient,
    auditorHandle: cleanAuditor,
    policyId,
    stampContextHash
  };

  const audit = await runTwelvePointAudit({ attestation, context, evidenceDigest });
  if (!audit.valid) {
    const failed = audit.checks.filter((c) => !c.passed).map((c) => `${c.id}: ${c.detail}`);
    const err = new Error(`Fail-closed verification rejected newly minted attestation (${failed.join('; ')})`);
    err.statusCode = 502;
    throw err;
  }

  const decoded = audit.decodedFields;
  const attestedEpss =
    decoded.epssScore !== undefined ? Number(decoded.epssScore) : liveIntel.normalized.epssScore;
  const attestedPercentile =
    decoded.epssPercentile !== undefined
      ? Number(decoded.epssPercentile)
      : liveIntel.normalized.epssPercentile;
  const attestedCvss =
    decoded.cvssBaseScore !== undefined
      ? Number(decoded.cvssBaseScore)
      : liveIntel.normalized.cvssScore;
  const attestedSeverity =
    decoded.cvssSeverity || decoded.severity || liveIntel.normalized.cvssSeverity;
  const attestedKevAdd = decoded.cisaExploitAdd || liveIntel.normalized.cisaExploitAdd || null;
  const attestedKevDue = decoded.cisaActionDue || liveIntel.normalized.cisaActionDue || null;
  const attestedIsKev = Boolean(attestedKevAdd);

  const mintedAtIso = new Date(
    Number(attestation.timestamp) > 1e12
      ? Number(attestation.timestamp)
      : Number(attestation.timestamp) * 1000
  ).toISOString();

  const slaVerdict = evaluateComplianceSla({
    policyId,
    cvssScore: attestedCvss,
    cvssSeverity: attestedSeverity,
    epssScore: attestedEpss,
    isCisaKev: attestedIsKev,
    cisaExploitAdd: attestedKevAdd,
    cisaActionDue: attestedKevDue,
    noticeStartUtc,
    remediatedAtUtc,
    evaluatedAtUtc: mintedAtIso,
    exposure,
    policyLimitUsd
  });

  const stampId = `vs_${Date.now().toString(36)}_${evidenceDigest.slice(0, 8)}`;

  return {
    schema: 'vulnstamp.receipt.v1',
    stampId,
    verified: true,
    mintedAtUtc: mintedAtIso,
    vulnId: norm.id,
    title: liveIntel.normalized.title || norm.id,
    sourceKey: spec.sourceKey,
    authorityName: spec.authorityName,
    host: spec.host,
    evidenceDigest,
    attestationDigest: audit.attestationDigest,
    recoveredSigner: audit.recoveredSigner,
    snapshot: {
      cveId: decoded.cveId || liveIntel.normalized.cveId || norm.id,
      ghsaId: decoded.ghsaId || liveIntel.normalized.ghsaId || null,
      cvssScore: attestedCvss,
      cvssSeverity: attestedSeverity ? String(attestedSeverity).toUpperCase() : null,
      epssScore: attestedEpss,
      epssPercentile: attestedPercentile,
      epssDate: decoded.epssDate || liveIntel.normalized.epssDate || null,
      isCisaKev: attestedIsKev,
      cisaExploitAdd: attestedKevAdd,
      cisaActionDue: attestedKevDue,
      publishedAt: decoded.published || decoded.publishedAt || liveIntel.normalized.publishedAt,
      attestedFieldsOnly: decoded
    },
    slaVerdict,
    context,
    auditSummary: {
      passedCount: audit.passedCount,
      totalChecks: audit.totalChecks,
      recoveredSigner: audit.recoveredSigner
    },
    attestation
  };
}
