import fs from 'node:fs';
import path from 'node:path';

let loaded = false;

export function loadLocalEnv(customPath) {
  const envFile = customPath || path.join(process.cwd(), '.env');
  if (!fs.existsSync(envFile)) {
    loaded = true;
    return;
  }
  try {
    const raw = fs.readFileSync(envFile, 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eqIdx = trimmed.indexOf('=');
      if (eqIdx <= 0) continue;
      const key = trimmed.slice(0, eqIdx).trim();
      let val = trimmed.slice(eqIdx + 1).trim();
      if (
        (val.startsWith('"') && val.endsWith('"')) ||
        (val.startsWith("'") && val.endsWith("'"))
      ) {
        val = val.slice(1, -1);
      }
      if (process.env[key] === undefined || process.env[key] === '') {
        process.env[key] = val;
      }
    }
  } catch {
    // Ignore unreadable .env on serverless environments
  }
  loaded = true;
}
