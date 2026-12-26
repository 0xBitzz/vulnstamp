import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { loadLocalEnv } from './env.mjs';

loadLocalEnv();

const STAMPS_PREFIX = 'vulnstamp/stamps/';
const DIGESTS_PREFIX = 'vulnstamp/digests/';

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

function getBlobToken() {
  return (process.env.BLOB_READ_WRITE_TOKEN || '').trim();
}

function hasVercelBlobToken() {
  return Boolean(getBlobToken());
}

export function getStorageBackendInfo() {
  if (hasVercelBlobToken()) {
    return { mode: 'vercel-blob', location: STAMPS_PREFIX, durableCloud: true };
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

function readLocalLedger() {
  const filePath = resolveLocalLedgerPath();
  if (!fs.existsSync(filePath)) return emptyLedger();
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    return parsed && Array.isArray(parsed.stamps) ? parsed : emptyLedger();
  } catch {
    return emptyLedger();
  }
}

function writeLocalLedger(ledger) {
  ledger.updatedAtUtc = new Date().toISOString();
  const filePath = resolveLocalLedgerPath();
  const tmpFile = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(ledger, null, 2), 'utf8');
  fs.renameSync(tmpFile, filePath);
}

async function fetchPrivateBlobJson(blobEntry) {
  const token = getBlobToken();
  const resp = await fetch(blobEntry.downloadUrl || blobEntry.url, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
    cache: 'no-store'
  });
  if (!resp.ok) return null;
  return await resp.json();
}

export async function listStamps({ limit = 50, vulnId = null } = {}) {
  const maxItems = Math.max(1, Math.min(200, Number(limit) || 50));

  if (hasVercelBlobToken()) {
    const blobMod = await import('@vercel/blob');
    const listed = await blobMod.list({ prefix: STAMPS_PREFIX, limit: 200 });
    const sortedBlobs = (listed?.blobs || [])
      .filter((b) => b.pathname.endsWith('.json'))
      .sort((a, b) => new Date(b.uploadedAt).getTime() - new Date(a.uploadedAt).getTime());

    const records = (
      await Promise.all(sortedBlobs.slice(0, Math.min(sortedBlobs.length, 60)).map(fetchPrivateBlobJson))
    ).filter(Boolean);

    records.sort(
      (a, b) => Date.parse(b.mintedAtUtc || 0) - Date.parse(a.mintedAtUtc || 0)
    );

    let filtered = records;
    if (vulnId) {
      const target = String(vulnId).trim().toUpperCase();
      filtered = records.filter((s) => String(s.vulnId || '').toUpperCase() === target);
    }
    return filtered.slice(0, maxItems);
  }

  const ledger = readLocalLedger();
  let items = ledger.stamps || [];
  if (vulnId) {
    const target = String(vulnId).trim().toUpperCase();
    items = items.filter((s) => String(s.vulnId || '').toUpperCase() === target);
  }
  return items.slice(0, maxItems);
}

export async function getStampById(stampId) {
  const cleanId = String(stampId || '').replace(/[^a-zA-Z0-9_-]/g, '');
  if (!cleanId) return null;

  if (hasVercelBlobToken()) {
    const blobMod = await import('@vercel/blob');
    const targetPath = `${STAMPS_PREFIX}${cleanId}.json`;
    const listed = await blobMod.list({ prefix: targetPath, limit: 5 });
    const exact = (listed?.blobs || []).find((b) => b.pathname === targetPath);
    if (!exact) return null;
    return await fetchPrivateBlobJson(exact);
  }

  const ledger = readLocalLedger();
  return (ledger.stamps || []).find((s) => s.stampId === cleanId) || null;
}

export async function saveVerifiedStamp(stampRecord) {
  if (!stampRecord?.stampId || !stampRecord?.evidenceDigest) {
    throw new Error('Cannot persist stamp without stampId and evidenceDigest.');
  }

  if (hasVercelBlobToken()) {
    const blobMod = await import('@vercel/blob');
    const digestPath = `${DIGESTS_PREFIX}${stampRecord.evidenceDigest}.json`;
    const stampPath = `${STAMPS_PREFIX}${stampRecord.stampId}.json`;

    // Check anti-replay lock atomically via immutable digest blob
    const existingDigest = await blobMod.list({ prefix: digestPath, limit: 2 });
    if ((existingDigest?.blobs || []).some((b) => b.pathname === digestPath)) {
      const err = new Error(
        `Anti-Replay Lock: Attestation digest already sealed in ledger.`
      );
      err.statusCode = 409;
      throw err;
    }

    try {
      await blobMod.put(
        digestPath,
        JSON.stringify({
          stampId: stampRecord.stampId,
          evidenceDigest: stampRecord.evidenceDigest,
          claimedAtUtc: new Date().toISOString()
        }),
        {
          access: 'private',
          addRandomSuffix: false,
          allowOverwrite: false,
          contentType: 'application/json'
        }
      );
    } catch {
      const err = new Error('Anti-Replay Lock: Attestation digest already sealed in ledger.');
      err.statusCode = 409;
      throw err;
    }

    await blobMod.put(stampPath, JSON.stringify(stampRecord, null, 2), {
      access: 'private',
      addRandomSuffix: false,
      allowOverwrite: false,
      contentType: 'application/json'
    });

    return stampRecord;
  }

  const ledger = readLocalLedger();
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
  writeLocalLedger(ledger);
  return stampRecord;
}
