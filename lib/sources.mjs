import net from 'node:net';

export const CVE_REGEX = /^CVE-(1999|20\d{2})-\d{4,7}$/i;
export const GHSA_REGEX = /^GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}$/i;

export const ALLOWED_ATTESTATION_HOSTS = Object.freeze({
  'api.first.org': {
    sourceKey: 'epss',
    name: 'FIRST.org EPSS Feed',
    authority: 'Forum of Incident Response and Security Teams (FIRST)',
    tlsCipher: 'ECDHE-RSA-AES128-GCM-SHA256',
    description: 'Daily Exploit Prediction Scoring System (EPSS) 30-day exploitation probability & percentile.'
  },
  'services.nvd.nist.gov': {
    sourceKey: 'nvd',
    name: 'NIST NVD v2.0 + CISA KEV',
    authority: 'U.S. National Institute of Standards and Technology (NIST)',
    tlsCipher: 'ECDHE-RSA-AES128-GCM-SHA256',
    description: 'Official CVSS v3.1/v4.0 severity metrics and embedded CISA Known Exploited Vulnerabilities (KEV) mandates.'
  },
  'api.github.com': {
    sourceKey: 'ghsa',
    name: 'GitHub Security Advisories',
    authority: 'GitHub Advisory Database (GHSA)',
    tlsCipher: 'ECDHE-RSA-AES128-GCM-SHA256',
    description: 'Reviewed ecosystem security advisories, GHSA identifiers, severity ratings, and patched package ranges.'
  },
  'api.osv.dev': {
    sourceKey: 'osv',
    name: 'Google OSV.dev Advisory DB',
    authority: 'Open Source Vulnerabilities (OSV)',
    tlsCipher: 'ECDHE-RSA-AES128-GCM-SHA256',
    description: 'Open-source package vulnerability database linking upstream commits and fixed versions.'
  }
});

export const CURATED_VULNS = Object.freeze([
  {
    cveId: 'CVE-2021-44228',
    ghsaId: 'GHSA-jfh8-c2jp-5v3q',
    title: 'Apache Log4j2 JNDI RCE (Log4Shell)',
    product: 'Apache Log4j2',
    category: 'RCE · CISA KEV',
    highlight: 'CVSS 10.0 · EPSS 99.9% · Active KEV'
  },
  {
    cveId: 'CVE-2024-3094',
    ghsaId: 'GHSA-rxwq-x6h5-x525',
    title: 'XZ Utils / liblzma Supply-Chain Backdoor',
    product: 'XZ Utils (liblzma)',
    category: 'Supply Chain · sshd',
    highlight: 'CVSS 10.0 · Pre-auth SSH backdoor'
  },
  {
    cveId: 'CVE-2024-3400',
    ghsaId: null,
    title: 'Palo Alto PAN-OS GlobalProtect Command Injection',
    product: 'Palo Alto PAN-OS',
    category: 'Zero-Day · CISA KEV',
    highlight: 'CVSS 10.0 · Enterprise firewall KEV'
  },
  {
    cveId: 'CVE-2023-34362',
    ghsaId: null,
    title: 'Progress MOVEit Transfer SQLi Zero-Day',
    product: 'Progress MOVEit',
    category: 'Ransomware · CISA KEV',
    highlight: 'CVSS 9.8 · Major cyber-insurance disputes'
  },
  {
    cveId: 'CVE-2024-6387',
    ghsaId: null,
    title: 'OpenSSH Server Signal Race Condition (regreSSHion)',
    product: 'OpenSSH sshd',
    category: 'Unauth RCE · Linux',
    highlight: 'CVSS 8.1 · glibc sshd race condition'
  },
  {
    cveId: 'CVE-2023-4966',
    ghsaId: null,
    title: 'Citrix NetScaler ADC/Gateway Session Bleed (Citrix Bleed)',
    product: 'Citrix NetScaler',
    category: 'Session Hijack · CISA KEV',
    highlight: 'CVSS 9.4 · Widespread MFA bypass KEV'
  },
  {
    cveId: 'CVE-2024-21762',
    ghsaId: null,
    title: 'Fortinet FortiOS SSL-VPN Out-of-Bounds Write',
    product: 'Fortinet FortiOS',
    category: 'VPN Zero-Day · CISA KEV',
    highlight: 'CVSS 9.8 · Emergency CISA mandate'
  },
  {
    cveId: 'CVE-2024-21887',
    ghsaId: null,
    title: 'Ivanti Connect Secure & Policy Secure Command Injection',
    product: 'Ivanti Connect Secure',
    category: 'Zero-Day · CISA KEV',
    highlight: 'CVSS 9.1 · Chained web-component RCE'
  }
]);

export function isPrivateOrBlockedIp(host) {
  const clean = String(host || '').replace(/^\[|\]$/g, '').toLowerCase();
  if (!clean) return true;
  if (
    clean === 'localhost' ||
    clean.endsWith('.localhost') ||
    clean.endsWith('.local') ||
    clean.endsWith('.internal')
  ) {
    return true;
  }

  const ipVersion = net.isIP(clean);
  if (ipVersion === 4) {
    const parts = clean.split('.').map(Number);
    const [a, b] = parts;
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      a >= 224
    ) {
      return true;
    }
    return true; // Direct IP literals are never permitted; canonical DNS hosts only
  }

  if (ipVersion === 6) {
    return true; // Block all raw IPv6 literals
  }

  return false;
}

export function assertSafeAttestationUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || ''));
  } catch {
    const err = new Error('Invalid target URL syntax.');
    err.statusCode = 400;
    throw err;
  }

  if (parsed.protocol !== 'https:') {
    const err = new Error('SSRF Guard: Only HTTPS endpoints are permitted.');
    err.statusCode = 400;
    throw err;
  }
  if (parsed.username || parsed.password) {
    const err = new Error('SSRF Guard: Embedded URL credentials are forbidden.');
    err.statusCode = 400;
    throw err;
  }
  if (parsed.port && parsed.port !== '443') {
    const err = new Error('SSRF Guard: Non-standard HTTPS ports are forbidden.');
    err.statusCode = 400;
    throw err;
  }
  const host = parsed.hostname.toLowerCase();
  if (isPrivateOrBlockedIp(host)) {
    const err = new Error(`SSRF Guard: Private, loopback, or IP-literal target blocked (${host}).`);
    err.statusCode = 400;
    throw err;
  }
  if (!Object.prototype.hasOwnProperty.call(ALLOWED_ATTESTATION_HOSTS, host)) {
    const err = new Error(
      `SSRF Guard: Host "${host}" is not in the pinned vulnerability authority allowlist.`
    );
    err.statusCode = 400;
    throw err;
  }

  return parsed;
}

export function normalizeVulnIdentifier(rawId) {
  const cleaned = String(rawId || '').trim();
  if (CVE_REGEX.test(cleaned)) {
    return { type: 'CVE', id: cleaned.toUpperCase() };
  }
  if (GHSA_REGEX.test(cleaned)) {
    const parts = cleaned.split('-');
    return {
      type: 'GHSA',
      id: `GHSA-${parts[1].toLowerCase()}-${parts[2].toLowerCase()}-${parts[3].toLowerCase()}`
    };
  }
  const err = new Error(
    'Invalid vulnerability identifier. Expected CVE-YYYY-NNNN (e.g., CVE-2024-3094) or GHSA-xxxx-xxxx-xxxx.'
  );
  err.statusCode = 400;
  throw err;
}

export function buildSourceSpec(sourceKey, vulnInput) {
  const norm = normalizeVulnIdentifier(vulnInput);
  const key = String(sourceKey || 'epss').trim().toLowerCase();

  if (key === 'epss') {
    if (norm.type !== 'CVE') {
      const err = new Error('FIRST.org EPSS requires a CVE identifier (e.g., CVE-2021-44228).');
      err.statusCode = 400;
      throw err;
    }
    const url = `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(norm.id)}`;
    assertSafeAttestationUrl(url);
    return {
      sourceKey: 'epss',
      vulnId: norm.id,
      host: 'api.first.org',
      authorityName: ALLOWED_ATTESTATION_HOSTS['api.first.org'].name,
      url,
      headers: {
        Accept: 'application/json',
        'Accept-Encoding': 'identity',
        'User-Agent': 'VulnStamp-zkTLS/1.0'
      },
      defaultResolves: [
        { keyName: 'cveId', parseType: 'json', parsePath: '$.data[0].cve' },
        { keyName: 'epssScore', parseType: 'json', parsePath: '$.data[0].epss' },
        { keyName: 'epssPercentile', parseType: 'json', parsePath: '$.data[0].percentile' },
        { keyName: 'epssDate', parseType: 'json', parsePath: '$.data[0].date' }
      ]
    };
  }

  if (key === 'nvd') {
    if (norm.type !== 'CVE') {
      const err = new Error('NIST NVD requires a CVE identifier (e.g., CVE-2024-3400).');
      err.statusCode = 400;
      throw err;
    }
    const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(norm.id)}`;
    assertSafeAttestationUrl(url);
    return {
      sourceKey: 'nvd',
      vulnId: norm.id,
      host: 'services.nvd.nist.gov',
      authorityName: ALLOWED_ATTESTATION_HOSTS['services.nvd.nist.gov'].name,
      url,
      headers: {
        Accept: 'application/json',
        'Accept-Encoding': 'identity',
        'User-Agent': 'VulnStamp-zkTLS/1.0'
      },
      defaultResolves: [
        { keyName: 'cveId', parseType: 'json', parsePath: '$.vulnerabilities[0].cve.id' },
        { keyName: 'vulnStatus', parseType: 'json', parsePath: '$.vulnerabilities[0].cve.vulnStatus' },
        { keyName: 'published', parseType: 'json', parsePath: '$.vulnerabilities[0].cve.published' },
        { keyName: 'lastModified', parseType: 'json', parsePath: '$.vulnerabilities[0].cve.lastModified' }
      ]
    };
  }

  if (key === 'ghsa') {
    if (norm.type !== 'CVE') {
      const err = new Error('GitHub Advisory CVE lookup requires a CVE-YYYY-NNNN identifier.');
      err.statusCode = 400;
      throw err;
    }
    const url = `https://api.github.com/advisories?cve_id=${encodeURIComponent(norm.id)}`;
    assertSafeAttestationUrl(url);
    return {
      sourceKey: 'ghsa',
      vulnId: norm.id,
      host: 'api.github.com',
      authorityName: ALLOWED_ATTESTATION_HOSTS['api.github.com'].name,
      url,
      headers: {
        Accept: 'application/vnd.github+json',
        'Accept-Encoding': 'identity',
        'User-Agent': 'VulnStamp-zkTLS/1.0'
      },
      defaultResolves: [
        { keyName: 'ghsaId', parseType: 'json', parsePath: '$[0].ghsa_id' },
        { keyName: 'cveId', parseType: 'json', parsePath: '$[0].cve_id' },
        { keyName: 'severity', parseType: 'json', parsePath: '$[0].severity' },
        { keyName: 'publishedAt', parseType: 'json', parsePath: '$[0].published_at' }
      ]
    };
  }

  if (key === 'osv') {
    const url = `https://api.osv.dev/v1/vulns/${encodeURIComponent(norm.id)}`;
    assertSafeAttestationUrl(url);
    return {
      sourceKey: 'osv',
      vulnId: norm.id,
      host: 'api.osv.dev',
      authorityName: ALLOWED_ATTESTATION_HOSTS['api.osv.dev'].name,
      url,
      headers: {
        Accept: 'application/json',
        'Accept-Encoding': 'identity',
        'User-Agent': 'VulnStamp-zkTLS/1.0'
      },
      defaultResolves: [
        { keyName: 'osvId', parseType: 'json', parsePath: '$.id' },
        { keyName: 'modified', parseType: 'json', parsePath: '$.modified' },
        { keyName: 'published', parseType: 'json', parsePath: '$.published' }
      ]
    };
  }

  const err = new Error(`Unsupported vulnerability source "${sourceKey}". Use epss, nvd, ghsa, or osv.`);
  err.statusCode = 400;
  throw err;
}

export async function fetchLiveVulnerabilityIntel(vulnInput) {
  const norm = normalizeVulnIdentifier(vulnInput);
  const headers = {
    Accept: 'application/json',
    'Accept-Encoding': 'identity',
    'User-Agent': 'VulnStamp-zkTLS/1.0'
  };

  const results = {
    vulnId: norm.id,
    identifierType: norm.type,
    fetchedAtUtc: new Date().toISOString(),
    epss: null,
    nvd: null,
    ghsa: null,
    osv: null,
    normalized: {
      cveId: norm.type === 'CVE' ? norm.id : null,
      ghsaId: norm.type === 'GHSA' ? norm.id : null,
      title: null,
      description: null,
      cvssScore: null,
      cvssSeverity: null,
      cvssVector: null,
      epssScore: null,
      epssPercentile: null,
      epssDate: null,
      isCisaKev: false,
      cisaExploitAdd: null,
      cisaActionDue: null,
      cisaRequiredAction: null,
      publishedAt: null,
      lastModifiedAt: null,
      patchedVersions: []
    }
  };

  const tasks = [];

  if (norm.type === 'CVE') {
    tasks.push(
      fetch(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(norm.id)}`, { headers })
        .then(async (r) => (r.ok ? r.json() : null))
        .then((json) => {
          const row = json?.data?.[0];
          if (row) {
            results.epss = row;
            results.normalized.epssScore = Number(row.epss);
            results.normalized.epssPercentile = Number(row.percentile);
            results.normalized.epssDate = row.date || null;
          }
        })
        .catch(() => {})
    );

    tasks.push(
      fetch(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(norm.id)}`, {
        headers
      })
        .then(async (r) => (r.ok ? r.json() : null))
        .then((json) => {
          const cve = json?.vulnerabilities?.[0]?.cve;
          if (!cve) return;
          const v31 = cve.metrics?.cvssMetricV31?.[0]?.cvssData;
          const v40 = cve.metrics?.cvssMetricV40?.[0]?.cvssData;
          const v30 = cve.metrics?.cvssMetricV30?.[0]?.cvssData;
          const metric = v31 || v40 || v30 || null;
          const desc =
            (cve.descriptions || []).find((d) => d.lang === 'en')?.value ||
            cve.descriptions?.[0]?.value ||
            null;

          results.nvd = {
            id: cve.id,
            vulnStatus: cve.vulnStatus,
            published: cve.published,
            lastModified: cve.lastModified,
            hasCvssV31: Boolean(v31),
            cvssScore: metric?.baseScore ?? null,
            cvssSeverity: metric?.baseSeverity ?? null,
            cvssVector: metric?.vectorString ?? null,
            cisaExploitAdd: cve.cisaExploitAdd || null,
            cisaActionDue: cve.cisaActionDue || null,
            cisaVulnerabilityName: cve.cisaVulnerabilityName || null,
            cisaRequiredAction: cve.cisaRequiredAction || null
          };

          results.normalized.title =
            cve.cisaVulnerabilityName || results.normalized.title || `${cve.id} Advisory`;
          results.normalized.description = desc || results.normalized.description;
          results.normalized.publishedAt = cve.published || results.normalized.publishedAt;
          results.normalized.lastModifiedAt = cve.lastModified || results.normalized.lastModifiedAt;

          if (metric?.baseScore !== undefined && metric?.baseScore !== null) {
            results.normalized.cvssScore = Number(metric.baseScore);
            results.normalized.cvssSeverity = String(metric.baseSeverity || '').toUpperCase();
            results.normalized.cvssVector = metric.vectorString || null;
          }
          if (cve.cisaExploitAdd) {
            results.normalized.isCisaKev = true;
            results.normalized.cisaExploitAdd = cve.cisaExploitAdd;
            results.normalized.cisaActionDue = cve.cisaActionDue || null;
            results.normalized.cisaRequiredAction = cve.cisaRequiredAction || null;
          }
        })
        .catch(() => {})
    );

    tasks.push(
      fetch(`https://api.github.com/advisories?cve_id=${encodeURIComponent(norm.id)}`, {
        headers: { ...headers, Accept: 'application/vnd.github+json' }
      })
        .then(async (r) => (r.ok ? r.json() : null))
        .then((arr) => {
          const adv = Array.isArray(arr) ? arr[0] : null;
          if (!adv) return;
          const patched = (adv.vulnerabilities || [])
            .filter((v) => v?.first_patched_version)
            .slice(0, 6)
            .map((v) => ({
              ecosystem: v.package?.ecosystem || 'pkg',
              package: v.package?.name || 'unknown',
              patchedVersion: v.first_patched_version
            }));

          results.ghsa = {
            ghsaId: adv.ghsa_id,
            cveId: adv.cve_id,
            summary: adv.summary,
            severity: adv.severity,
            cvssScore: adv.cvss?.score ?? null,
            publishedAt: adv.published_at,
            patched
          };
          results.normalized.ghsaId = adv.ghsa_id || results.normalized.ghsaId;
          if (!results.normalized.title || results.normalized.title.endsWith('Advisory')) {
            results.normalized.title = adv.summary || results.normalized.title;
          }
          if (results.normalized.cvssScore === null && adv.cvss?.score) {
            results.normalized.cvssScore = Number(adv.cvss.score);
          }
          if (!results.normalized.cvssSeverity && adv.severity) {
            results.normalized.cvssSeverity = String(adv.severity).toUpperCase();
          }
          results.normalized.patchedVersions = patched;
        })
        .catch(() => {})
    );
  } else {
    tasks.push(
      fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(norm.id)}`, { headers })
        .then(async (r) => (r.ok ? r.json() : null))
        .then((osv) => {
          if (!osv?.id) return;
          results.osv = {
            id: osv.id,
            summary: osv.summary || null,
            published: osv.published || null,
            modified: osv.modified || null,
            aliases: osv.aliases || []
          };
          const cveAlias = (osv.aliases || []).find((a) => CVE_REGEX.test(a));
          results.normalized.cveId = cveAlias || null;
          results.normalized.title = osv.summary || osv.id;
          results.normalized.description = osv.details ? osv.details.slice(0, 420) : null;
          results.normalized.publishedAt = osv.published || null;
          results.normalized.lastModifiedAt = osv.modified || null;
        })
        .catch(() => {})
    );
  }

  await Promise.all(tasks);
  return results;
}
