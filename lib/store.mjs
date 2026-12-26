import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { loadLocalEnv } from './env.mjs';

loadLocalEnv();

const BLOB_PATHNAME = 'vulnstamp/ledger-v1.json';

function resolveLocalLedgerPath() {
  if (process.env.VULNSTAMP_LEDGER_PATH) {
    return process.env.VULNSTAMP_LEDGER_PATH;
  }
  const preferredDir = path.join(process.cwd(), '.data');
  try {
    fs.mkdirSync(preferredDir, { recursive: true });
    fs.accessSync(preferredDir, fs.constants.W_OK);
    return path.join(preferredDir, 'vulnstamp-ledger.json');
  } catch {
    const tmpDir = path.join(os.tmpdir(), 'vulnstamp-data');
    fs.mkdirSync(tmpDir, { recursive: true });
    return path.join(tmpDir, 'vulnstamp-ledger.json');
  }
}

function hasVercelBlobToken() {
  return Boolean((process.env.BLOB_READ_WRITE_TOKEN || '').trim());
}

export function getStorageBackendInfo() {
  if (hasVercelBlobToken()) {
    return { mode: 'vercel-blob', location: BLOB_PATHNAME, durableCloud: true };
  }
  return { mode: 'local-json', location: resolveLocalLedgerPath(), durableCloud: false };
}

function emptyLedger() {
  return {
    schemaVersion: 'vulnstamp.ledger.v1',
    updatedAtUtc: new Date().toISOString(),
    claimedDigests: {},
    stamps: []
  };
}

async function readLedgerRaw() {
  if (hasVercelBlobToken()) {
    try {
      const blobMod = await import('@vercel/blob');
      const listed = await blobMod.list({ prefix: BLOB_PATHNAME, limit: 5 });
      const exact = (listed?.blobs || []).find((b) => b.pathname === BLOB_PATHNAME);
      if (!exact) return emptyLedger();
      const token = (process.env.BLOB_READ_WRITE_TOKEN || '').trim();
      const resp = await fetch(exact.downloadUrl || exact.url, {
        headers: token ? { Authorization: `Bearer ${token}` } : {}
      });
      if (!resp.ok) return emptyLedger();
      const parsed = await resp.json();
      return parsed && Array.isArray(parsed.stamps) ? parsed : emptyLedger();
    } catch {
      // Fall back cleanly if blob read fails
    }
  }

  const filePath = resolveLocalLedgerPath();
  if (!fs.existsSync(filePath)) {
    return emptyLedger();
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    return parsed && Array.isArray(parsed.stamps) ? parsed : emptyLedger();
  } catch {
    return emptyLedger();
  }
}

async function writeLedgerRaw(ledger) {
  ledger.updatedAtUtc = new Date().toISOString();

  if (hasVercelBlobToken()) {
    const blobMod = await import('@vercel/blob');
    await blobMod.put(BLOB_PATHNAME, JSON.stringify(ledger, null, 2), {
      access: 'private',
      addRandomSuffix: false,
      allowOverwrite: true,
      contentType: 'application/json'
    });
    return;
  }

  const filePath = resolveLocalLedgerPath();
  const tmpFile = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(ledger, null, 2), 'utf8');
  fs.renameSync(tmpFile, filePath);
}

export async function listStamps({ limit = 50, vulnId = null } = {}) {
  const ledger = await readLedgerRaw();
  let items = ledger.stamps || [];
  if (vulnId) {
    const target = String(vulnId).trim().toUpperCase();
    items = items.filter((s) => String(s.vulnId || '').toUpperCase() === target);
  }
  return items.slice(0, Math.max(1, Math.min(200, Number(limit) || 50)));
}

export async function getStampById(stampId) {
  const ledger = await readLedgerRaw();
  return (ledger.stamps || []).find((s) => s.stampId === stampId) || null;
}

export async function saveVerifiedStamp(stampRecord) {
  if (!stampRecord?.stampId || !stampRecord?.evidenceDigest) {
    throw new Error('Cannot persist stamp without stampId and evidenceDigest.');
  }
  const ledger = await readLedgerRaw();
  ledger.claimedDigests = ledger.claimedDigests || {};

  if (ledger.claimedDigests[stampRecord.evidenceDigest]) {
    const existingId = ledger.claimedDigests[stampRecord.evidenceDigest];
    const err = new Error(
      `Anti-Replay Lock: Attestation digest already sealed in ledger as ${existingId}.`
    );
    err.statusCode = 409;
    throw err;
  }

  if ((ledger.stamps || []).some((s) => s.stampId === stampRecord.stampId)) {
    const err = new Error(`Duplicate stampId ${stampRecord.stampId}.`);
    err.statusCode = 409;
    throw err;
  }

  ledger.claimedDigests[stampRecord.evidenceDigest] = stampRecord.stampId;
  ledger.stamps = [stampRecord, ...(ledger.stamps || [])].slice(0, 250);
  await writeLedgerRaw(ledger);
  return stampRecord;
}
