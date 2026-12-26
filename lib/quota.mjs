import crypto from 'node:crypto';
import { loadLocalEnv } from './env.mjs';

loadLocalEnv();

const POW_SECRET =
  process.env.VULNSTAMP_POW_SECRET ||
  crypto.createHash('sha256').update(`vulnstamp-pow:${process.pid}:${Date.now()}`).digest('hex');

const usedChallenges = new Map();
const ipLastStampAt = new Map();
const ipDailyCounts = new Map();
let globalDaily = { day: utcDayKey(), count: 0 };

function utcDayKey() {
  return new Date().toISOString().slice(0, 10);
}

function pruneMaps() {
  const now = Date.now();
  for (const [id, exp] of usedChallenges.entries()) {
    if (exp < now) usedChallenges.delete(id);
  }
  const today = utcDayKey();
  if (globalDaily.day !== today) {
    globalDaily = { day: today, count: 0 };
    ipDailyCounts.clear();
  }
}

export function getQuotaConfig() {
  const difficulty = Math.max(2, Math.min(6, Number(process.env.VULNSTAMP_POW_DIFFICULTY) || 4));
  const dailyGlobalCap = Math.max(1, Number(process.env.VULNSTAMP_DAILY_GLOBAL_CAP) || 30);
  const dailyIpCap = Math.max(1, Number(process.env.VULNSTAMP_DAILY_IP_CAP) || 6);
  const cooldownMs = Math.max(0, Number(process.env.VULNSTAMP_IP_COOLDOWN_MS) || 12000);
  return { difficulty, dailyGlobalCap, dailyIpCap, cooldownMs };
}

export function issuePowChallenge(clientIp = 'unknown') {
  pruneMaps();
  const { difficulty } = getQuotaConfig();
  const challengeId = crypto.randomBytes(12).toString('hex');
  const issuedAt = Date.now();
  const expiresAt = issuedAt + 5 * 60 * 1000;
  const ipHash = crypto.createHash('sha256').update(String(clientIp)).digest('hex').slice(0, 16);
  const payload = `${challengeId}:${difficulty}:${expiresAt}:${ipHash}`;
  const mac = crypto.createHmac('sha256', POW_SECRET).update(payload).digest('hex');

  return {
    challengeId,
    difficulty,
    prefixTarget: '0'.repeat(difficulty),
    expiresAt,
    ipHash,
    token: `${payload}:${mac}`
  };
}

export function verifyAndConsumePow({ token, nonce, clientIp = 'unknown' }) {
  pruneMaps();
  if (!token || typeof token !== 'string' || nonce === undefined || nonce === null) {
    const err = new Error('Missing browser Proof-of-Work challenge token or nonce.');
    err.statusCode = 429;
    throw err;
  }
  const parts = token.split(':');
  if (parts.length !== 5) {
    const err = new Error('Malformed Proof-of-Work challenge token.');
    err.statusCode = 429;
    throw err;
  }
  const [challengeId, diffStr, expStr, ipHash, providedMac] = parts;
  const payload = `${challengeId}:${diffStr}:${expStr}:${ipHash}`;
  const expectedMac = crypto.createHmac('sha256', POW_SECRET).update(payload).digest('hex');

  const a = Buffer.from(providedMac, 'utf8');
  const b = Buffer.from(expectedMac, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    const err = new Error('Invalid Proof-of-Work token HMAC.');
    err.statusCode = 429;
    throw err;
  }

  const expiresAt = Number(expStr);
  if (!Number.isFinite(expiresAt) || Date.now() > expiresAt) {
    const err = new Error('Proof-of-Work challenge expired. Request a fresh challenge.');
    err.statusCode = 429;
    throw err;
  }

  const expectedIpHash = crypto
    .createHash('sha256')
    .update(String(clientIp))
    .digest('hex')
    .slice(0, 16);
  if (ipHash !== expectedIpHash) {
    const err = new Error('Proof-of-Work challenge IP binding mismatch.');
    err.statusCode = 429;
    throw err;
  }

  if (usedChallenges.has(challengeId)) {
    const err = new Error('Proof-of-Work challenge was already redeemed (anti-replay).');
    err.statusCode = 429;
    throw err;
  }

  const difficulty = Number(diffStr);
  const digest = crypto
    .createHash('sha256')
    .update(`${token}:${String(nonce)}`)
    .digest('hex');
  if (!digest.startsWith('0'.repeat(difficulty))) {
    const err = new Error(
      `Proof-of-Work hash does not meet difficulty (${difficulty} leading hex zeros).`
    );
    err.statusCode = 429;
    throw err;
  }

  usedChallenges.set(challengeId, expiresAt + 60_000);
  return { challengeId, digest, difficulty };
}

export function checkAndReserveRateQuota(clientIp = 'unknown', { skipCooldown = false } = {}) {
  pruneMaps();
  const { dailyGlobalCap, dailyIpCap, cooldownMs } = getQuotaConfig();
  const ipKey = String(clientIp || 'unknown');
  const now = Date.now();

  if (!skipCooldown && cooldownMs > 0) {
    const last = ipLastStampAt.get(ipKey) || 0;
    if (now - last < cooldownMs) {
      const waitSec = Math.ceil((cooldownMs - (now - last)) / 1000);
      const err = new Error(`Rate guard active: please wait ${waitSec}s before minting another live zkTLS proof.`);
      err.statusCode = 429;
      throw err;
    }
  }

  const ipUsed = ipDailyCounts.get(ipKey) || 0;
  if (ipUsed >= dailyIpCap) {
    const err = new Error(`Daily per-IP live attestation quota reached (${dailyIpCap}/day).`);
    err.statusCode = 429;
    throw err;
  }

  if (globalDaily.count >= dailyGlobalCap) {
    const err = new Error(`Global daily attestation cap reached (${dailyGlobalCap}/day) to protect Primus App quota.`);
    err.statusCode = 429;
    throw err;
  }

  ipLastStampAt.set(ipKey, now);
  ipDailyCounts.set(ipKey, ipUsed + 1);
  globalDaily.count += 1;

  return {
    day: globalDaily.day,
    ipUsed: ipUsed + 1,
    dailyIpCap,
    globalUsed: globalDaily.count,
    dailyGlobalCap
  };
}

export function getQuotaSnapshot(clientIp = 'unknown') {
  pruneMaps();
  const cfg = getQuotaConfig();
  const ipUsed = ipDailyCounts.get(String(clientIp || 'unknown')) || 0;
  return {
    day: globalDaily.day,
    ipUsed,
    dailyIpCap: cfg.dailyIpCap,
    globalUsed: globalDaily.count,
    dailyGlobalCap: cfg.dailyGlobalCap,
    powDifficulty: cfg.difficulty,
    cooldownMs: cfg.cooldownMs
  };
}

export function resetQuotaForTests() {
  usedChallenges.clear();
  ipLastStampAt.clear();
  ipDailyCounts.clear();
  globalDaily = { day: utcDayKey(), count: 0 };
}
