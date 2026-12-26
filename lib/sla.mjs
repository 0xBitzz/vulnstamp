export const SLA_POLICIES = Object.freeze({
  'cisa-bod-22-01': {
    id: 'cisa-bod-22-01',
    name: 'CISA BOD 22-01 / FedRAMP Mandate',
    authority: 'U.S. Cybersecurity & Infrastructure Security Agency',
    summary: '14 days for Known Exploited Vulnerabilities (KEV); 30 days Critical; 90 days High; 180 days Moderate.',
    windowsHours: {
      kev: 14 * 24,
      epssHigh: 14 * 24,
      critical: 30 * 24,
      high: 90 * 24,
      medium: 180 * 24,
      low: 365 * 24
    },
    insuranceHaircutPct: { onTime: 0, warning: 0, breached: 35, kevBreached: 75 }
  },
  'cyber-insurance-ransomware': {
    id: 'cyber-insurance-ransomware',
    name: 'Cyber-Insurance Zero-Day & Ransomware Rider',
    authority: 'Enterprise Cyber Liability Underwriting Standard',
    summary: '48h emergency patch/mitigation for active CISA KEV or EPSS >= 50%; 7 days Critical (CVSS >= 9.0); 21 days High.',
    windowsHours: {
      kev: 48,
      epssHigh: 72,
      critical: 7 * 24,
      high: 21 * 24,
      medium: 60 * 24,
      low: 120 * 24
    },
    insuranceHaircutPct: { onTime: 0, warning: 10, breached: 50, kevBreached: 100 }
  },
  'pci-dss-v4': {
    id: 'pci-dss-v4',
    name: 'PCI-DSS v4.0 Req 6.3.3',
    authority: 'Payment Card Industry Security Standards Council',
    summary: '30 days mandatory remediation for all Critical and High vulnerabilities (CVSS >= 7.0) on cardholder environments.',
    windowsHours: {
      kev: 14 * 24,
      epssHigh: 21 * 24,
      critical: 30 * 24,
      high: 30 * 24,
      medium: 90 * 24,
      low: 180 * 24
    },
    insuranceHaircutPct: { onTime: 0, warning: 0, breached: 40, kevBreached: 80 }
  },
  'soc2-enterprise': {
    id: 'soc2-enterprise',
    name: 'SOC 2 Type II Enterprise SLA',
    authority: 'AICPA Trust Services Criteria (CC7.1)',
    summary: '7 days for KEV / EPSS >= 50%; 14 days Critical; 30 days High; 90 days Medium.',
    windowsHours: {
      kev: 7 * 24,
      epssHigh: 7 * 24,
      critical: 14 * 24,
      high: 30 * 24,
      medium: 90 * 24,
      low: 180 * 24
    },
    insuranceHaircutPct: { onTime: 0, warning: 0, breached: 25, kevBreached: 60 }
  },
  'eu-nis2-dora': {
    id: 'eu-nis2-dora',
    name: 'EU DORA / NIS2 Critical Infrastructure',
    authority: 'European Union Financial & Critical Sector Directive',
    summary: '72h mitigation for actively exploited vulnerabilities; 14 days Critical; 30 days High.',
    windowsHours: {
      kev: 72,
      epssHigh: 96,
      critical: 14 * 24,
      high: 30 * 24,
      medium: 60 * 24,
      low: 180 * 24
    },
    insuranceHaircutPct: { onTime: 0, warning: 5, breached: 45, kevBreached: 85 }
  }
});

export function classifySeverityTier({ cvssScore, cvssSeverity, isCisaKev, epssScore }) {
  if (isCisaKev) return 'kev';
  const epss = Number(epssScore ?? 0);
  if (Number.isFinite(epss) && epss >= 0.5) return 'epssHigh';

  const score = Number(cvssScore);
  if (Number.isFinite(score) && score > 0) {
    if (score >= 9.0) return 'critical';
    if (score >= 7.0) return 'high';
    if (score >= 4.0) return 'medium';
    return 'low';
  }

  const sev = String(cvssSeverity || '').toUpperCase();
  if (sev === 'CRITICAL') return 'critical';
  if (sev === 'HIGH') return 'high';
  if (sev === 'MEDIUM' || sev === 'MODERATE') return 'medium';
  if (Number.isFinite(epss) && epss >= 0.15) return 'high';
  return 'medium';
}

export function evaluateComplianceSla({
  policyId = 'cyber-insurance-ransomware',
  cvssScore = null,
  cvssSeverity = null,
  epssScore = null,
  isCisaKev = false,
  cisaExploitAdd = null,
  cisaActionDue = null,
  noticeStartUtc = null,
  remediatedAtUtc = null,
  evaluatedAtUtc = null,
  exposure = 'internet-facing',
  policyLimitUsd = 1000000
}) {
  const policy = SLA_POLICIES[policyId] || SLA_POLICIES['cyber-insurance-ransomware'];
  const tier = classifySeverityTier({ cvssScore, cvssSeverity, isCisaKev, epssScore });

  let baseWindowHours = policy.windowsHours[tier] ?? 30 * 24;
  let exposureMultiplier = 1;
  if (exposure === 'internal-segmented') {
    exposureMultiplier = isCisaKev ? 1 : 1.5;
  } else if (exposure === 'compensating-control') {
    exposureMultiplier = isCisaKev ? 1.25 : 2.0;
  }

  let mandatedWindowHours = Math.round(baseWindowHours * exposureMultiplier);

  const nowMs = evaluatedAtUtc ? Date.parse(evaluatedAtUtc) : Date.now();
  const defaultStartStr = cisaExploitAdd
    ? `${cisaExploitAdd}T00:00:00.000Z`
    : new Date(nowMs - 5 * 24 * 3600 * 1000).toISOString();
  const startMs = noticeStartUtc ? Date.parse(noticeStartUtc) : Date.parse(defaultStartStr);
  const safeStartMs = Number.isFinite(startMs) ? startMs : nowMs;

  // Honor explicit CISA KEV due date when evaluating CISA BOD 22-01 on KEV entries
  let deadlineMs = safeStartMs + mandatedWindowHours * 3600 * 1000;
  if (policy.id === 'cisa-bod-22-01' && isCisaKev && cisaExploitAdd && cisaActionDue) {
    const officialDueMs = Date.parse(`${cisaActionDue}T23:59:59.000Z`);
    if (Number.isFinite(officialDueMs) && officialDueMs > safeStartMs) {
      deadlineMs = officialDueMs;
      mandatedWindowHours = Math.max(1, Math.round((deadlineMs - safeStartMs) / (3600 * 1000)));
    }
  }

  const endMs = remediatedAtUtc ? Date.parse(remediatedAtUtc) : nowMs;
  const safeEndMs = Number.isFinite(endMs) ? Math.max(safeStartMs, endMs) : nowMs;
  const isRemediated = Boolean(remediatedAtUtc && Number.isFinite(Date.parse(remediatedAtUtc)));

  const elapsedHours = Number(((safeEndMs - safeStartMs) / (3600 * 1000)).toFixed(2));
  const deltaHours = Number(((safeEndMs - deadlineMs) / (3600 * 1000)).toFixed(2));
  const breached = safeEndMs > deadlineMs;
  const remainingHours = breached ? 0 : Number(((deadlineMs - safeEndMs) / (3600 * 1000)).toFixed(2));
  const overrunHours = breached ? deltaHours : 0;

  let verdict = 'WINDOW_OPEN';
  if (breached) {
    verdict = 'SLA_BREACHED';
  } else if (isRemediated) {
    verdict = 'COMPLIANT_PATCHED';
  } else if (remainingHours <= Math.min(24, mandatedWindowHours * 0.2)) {
    verdict = 'IMMINENT_DEADLINE';
  }

  const safeLimit = Math.max(0, Math.min(500_000_000, Number(policyLimitUsd) || 0));
  let haircutPct = 0;
  if (breached) {
    haircutPct = isCisaKev
      ? policy.insuranceHaircutPct.kevBreached
      : policy.insuranceHaircutPct.breached;
  } else if (verdict === 'IMMINENT_DEADLINE') {
    haircutPct = policy.insuranceHaircutPct.warning;
  }

  if (exposure === 'compensating-control' && breached && haircutPct > 0) {
    haircutPct = Math.round(haircutPct * 0.6); // Documented WAF / compensating control reduces claim denial
  }

  const estimatedClaimReductionUsd = Number(((safeLimit * haircutPct) / 100).toFixed(2));
  const eligiblePayoutUsd = Number((safeLimit - estimatedClaimReductionUsd).toFixed(2));

  let coverageVerdict = 'FULL_COVERAGE_ELIGIBLE';
  if (haircutPct >= 100) {
    coverageVerdict = 'NEGLIGENCE_EXCLUSION_TRIGGERED';
  } else if (haircutPct > 0) {
    coverageVerdict = 'COINSURANCE_SUBLIMIT_PENALTY';
  }

  return {
    policyId: policy.id,
    policyName: policy.name,
    authority: policy.authority,
    classifiedTier: tier,
    exposure,
    mandatedWindowHours,
    mandatedWindowDays: Number((mandatedWindowHours / 24).toFixed(2)),
    clockStartUtc: new Date(safeStartMs).toISOString(),
    deadlineUtc: new Date(deadlineMs).toISOString(),
    evaluatedEndUtc: new Date(safeEndMs).toISOString(),
    isRemediated,
    elapsedHours,
    remainingHours,
    overrunHours,
    breached,
    verdict,
    insurance: {
      policyLimitUsd: safeLimit,
      haircutPct,
      estimatedClaimReductionUsd,
      eligiblePayoutUsd,
      coverageVerdict
    }
  };
}

export function compareRiskSnapshots(olderSnap, newerSnap) {
  const oldEpss = Number(olderSnap?.epssScore ?? 0);
  const newEpss = Number(newerSnap?.epssScore ?? 0);
  const oldCvss = Number(olderSnap?.cvssScore ?? 0);
  const newCvss = Number(newerSnap?.cvssScore ?? 0);
  const oldKev = Boolean(olderSnap?.isCisaKev);
  const newKev = Boolean(newerSnap?.isCisaKev);

  const epssDeltaPctPts = Number(((newEpss - oldEpss) * 100).toFixed(3));
  const cvssDelta = Number((newCvss - oldCvss).toFixed(1));
  const kevEscalated = !oldKev && newKev;

  const driftFlags = [];
  if (kevEscalated) driftFlags.push('ADDED_TO_CISA_KEV_AFTER_BASELINE');
  if (Math.abs(epssDeltaPctPts) >= 5) {
    driftFlags.push(epssDeltaPctPts > 0 ? 'EPSS_SURGE_DETECTED' : 'EPSS_DECAY_DETECTED');
  }
  if (Math.abs(cvssDelta) >= 0.1) {
    driftFlags.push('RETROACTIVE_CVSS_REVISION');
  }

  return {
    kevEscalated,
    epssDeltaPctPts,
    cvssDelta,
    driftDetected: driftFlags.length > 0,
    driftFlags,
    auditFinding:
      driftFlags.length === 0
        ? 'No material exploitability or severity drift between the two timestamps.'
        : `Material risk drift proven: ${driftFlags.join(', ')}. Baseline compliance must be judged against the earlier attested state, not retroactive vendor/NVD revisions.`
  };
}
