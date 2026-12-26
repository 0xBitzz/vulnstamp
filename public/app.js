const state = {
  runtime: null,
  selectedVulnId: 'CVE-2021-44228',
  selectedSource: 'epss',
  liveIntel: null,
  liveSla: null,
  activeStamp: null,
  stamps: [],
  auditorHandle: localStorage.getItem('vulnstamp_handle') || 'guest',
  walletAddress: localStorage.getItem('vulnstamp_wallet') || '0x0000000000000000000000000000000000000000'
};

const SOURCE_URL_TEMPLATES = {
  epss: (id) => `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(id)}`,
  nvd: (id) => `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(id)}`,
  ghsa: (id) => `https://api.github.com/advisories?cve_id=${encodeURIComponent(id)}`,
  osv: (id) => `https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`
};

function $(id) {
  return document.getElementById(id);
}

function fmtUsd(n) {
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD',
    maximumFractionDigits: 0
  }).format(Number(n) || 0);
}

function shortAddr(addr) {
  if (!addr || addr.length < 12) return addr || '0x0000…0000';
  return `${addr.slice(0, 6)}…${addr.slice(-4)}`;
}

function toLocalDatetimeValue(isoStr) {
  if (!isoStr) return '';
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return '';
  const pad = (v) => String(v).padStart(2, '0');
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}T${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
}

function fromInputToIso(val) {
  if (!val) return null;
  const d = new Date(val);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

function updateIdentityUI() {
  const isZero = state.walletAddress === '0x0000000000000000000000000000000000000000';
  $('identityReadout').textContent = `${state.auditorHandle} · ${shortAddr(state.walletAddress)}`;
  $('walletBtnLabel').textContent = !isZero
    ? `${shortAddr(state.walletAddress)}`
    : state.auditorHandle !== 'guest'
      ? `Auditor: ${state.auditorHandle}`
      : 'Bind Auditor / Wallet';
}

function updateEndpointPreview() {
  const fn = SOURCE_URL_TEMPLATES[state.selectedSource] || SOURCE_URL_TEMPLATES.epss;
  $('previewEndpointUrl').textContent = fn(state.selectedVulnId);
}

function renderCuratedChips(list) {
  const wrap = $('curatedGrid');
  wrap.innerHTML = '';
  for (const item of list) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `cve-chip${item.cveId === state.selectedVulnId ? ' active' : ''}`;
    btn.innerHTML = `
      <span class="cve-chip-id">${item.cveId}</span>
      <span class="cve-chip-name">${item.product}</span>
      <span class="cve-chip-meta">${item.category}</span>
    `;
    btn.addEventListener('click', () => {
      state.selectedVulnId = item.cveId;
      $('vulnIdInput').value = item.cveId;
      renderCuratedChips(list);
      updateEndpointPreview();
      void loadLiveIntel(item.cveId, true);
    });
    wrap.appendChild(btn);
  }
}

async function solveBrowserPow(token, difficulty) {
  const enc = new TextEncoder();
  const targetPrefix = '0'.repeat(difficulty);
  let nonce = 0;
  while (true) {
    const bytes = enc.encode(`${token}:${nonce}`);
    const hashBuf = await crypto.subtle.digest('SHA-256', bytes);
    const arr = new Uint8Array(hashBuf);
    let hex = '';
    for (let i = 0; i < 4; i++) {
      hex += arr[i].toString(16).padStart(2, '0');
    }
    if (hex.startsWith(targetPrefix)) {
      return String(nonce);
    }
    nonce++;
    if (nonce % 2500 === 0) {
      await new Promise((r) => setTimeout(r, 0));
    }
  }
}

function renderSlaVerdict(sla, isVerifiedReceipt = false) {
  if (!sla) return;
  state.liveSla = sla;

  const banner = $('slaVerdictBanner');
  banner.classList.remove('breached', 'compliant');
  if (sla.breached) banner.classList.add('breached');
  else if (sla.verdict === 'COMPLIANT_PATCHED') banner.classList.add('compliant');

  $('slaPolicyTitle').textContent = `${sla.policyName} · ${isVerifiedReceipt ? 'ZKTLS SEALED VERDICT' : 'LIVE PREVIEW'}`;

  const verdictLabels = {
    SLA_BREACHED: `SLA BREACHED (+${sla.overrunHours}h over deadline)`,
    COMPLIANT_PATCHED: `COMPLIANT — Remediated within ${sla.elapsedHours}h window`,
    IMMINENT_DEADLINE: `IMMINENT SLA DEADLINE (${sla.remainingHours}h remaining)`,
    WINDOW_OPEN: `PATCH WINDOW OPEN (${sla.remainingHours}h remaining)`
  };
  $('slaVerdictHeading').textContent = verdictLabels[sla.verdict] || sla.verdict;
  $('slaVerdictSummary').textContent =
    `Coverage assessment: ${sla.insurance.coverageVerdict.replace(/_/g, ' ')}. ` +
    (sla.insurance.estimatedClaimReductionUsd > 0
      ? `Estimated claim reduction of ${fmtUsd(sla.insurance.estimatedClaimReductionUsd)} (${sla.insurance.haircutPct}% haircut on ${fmtUsd(sla.insurance.policyLimitUsd)} limit).`
      : `Full ${fmtUsd(sla.insurance.policyLimitUsd)} policy limit preserved.`);

  $('slaEligiblePayout').textContent = fmtUsd(sla.insurance.eligiblePayoutUsd);
  $('slaHaircutNote').textContent =
    sla.insurance.haircutPct > 0
      ? `-${sla.insurance.haircutPct}% (${fmtUsd(sla.insurance.estimatedClaimReductionUsd)} penalty)`
      : '0% SLA penalty · Full coverage';

  $('slaTierVal').textContent = sla.classifiedTier.toUpperCase();
  $('slaWindowVal').textContent = `${sla.mandatedWindowHours}h (${sla.mandatedWindowDays}d)`;
  $('slaDeadlineVal').textContent = sla.deadlineUtc.replace('T', ' ').slice(0, 16) + ' UTC';
  $('slaElapsedVal').textContent = sla.breached
    ? `${sla.elapsedHours}h (+${sla.overrunHours}h late)`
    : `${sla.elapsedHours}h elapsed`;
}

function renderAuditChecklist(containerId, audit) {
  const el = $(containerId);
  el.innerHTML = '';
  if (!audit || !Array.isArray(audit.checks)) return;

  for (const c of audit.checks) {
    const div = document.createElement('div');
    div.className = `check-item ${c.passed ? 'pass' : 'fail'}`;
    div.innerHTML = `
      <div class="check-top">
        <span>${c.label}</span>
        <span class="check-pill ${c.passed ? 'pass' : 'fail'}">${c.passed ? 'PASS' : 'FAIL'}</span>
      </div>
      <div class="check-detail">${c.detail || ''}</div>
    `;
    el.appendChild(div);
  }
}

async function selectSealedStamp(stamp) {
  state.activeStamp = stamp;
  $('activeReceiptBadge').className = 'mode-badge verified';
  $('activeReceiptBadge').textContent = `VERIFIED ZKTLS · ${stamp.stampId}`;
  $('btnDownloadJson').disabled = false;
  $('btnReverifyActive').disabled = false;

  renderSlaVerdict(stamp.slaVerdict, true);

  // Build Solidity calldata preview alongside receipt JSON
  const calldataPreview = {
    vulnstampReceipt: stamp,
    solidityAnchorCall: {
      contract: 'VulnStampRegistry.anchorVulnStamp(attestation, cveId, slaBreached)',
      baseSepoliaPrimusVerifier: '0xCE7cefB3B5A7eB44B59F60327A53c9Ce53B0afdE',
      args: {
        cveId: stamp.vulnId,
        slaBreached: Boolean(stamp.slaVerdict?.breached),
        attestationRecipient: stamp.attestation?.recipient
      }
    }
  };
  $('rawJsonViewer').textContent = JSON.stringify(calldataPreview, null, 2);

  // Run live 12-point re-verification
  const resp = await fetch(`/api/stamps/${encodeURIComponent(stamp.stampId)}/verify`);
  const data = await resp.json();
  if (data.audit) {
    $('auditHeadline').textContent = data.audit.valid
      ? `${data.audit.passedCount}/${data.audit.totalChecks} Cryptographic Checks PASS · Signer ${data.audit.recoveredSigner}`
      : `Verification FAILED (${data.audit.passedCount}/${data.audit.totalChecks})`;
    $('auditSubline').textContent = `Evidence Digest: ${stamp.evidenceDigest}`;
    renderAuditChecklist('auditChecklist', data.audit);
  }
  renderLedgerList();
}

function renderLedgerList() {
  const wrap = $('ledgerList');
  wrap.innerHTML = '';
  $('metricStampCount').textContent = String(state.stamps.length);

  if (state.stamps.length === 0) {
    wrap.innerHTML = `
      <div class="ledger-empty">
        <strong>0 sealed zkTLS receipts in ledger.</strong><br/>
        VulnStamp never fabricates signatures. Add your <code>PRIMUS_APP_ID</code> &amp; <code>PRIMUS_APP_SECRET</code> in <code>.env</code> to mint live proofs, or open <strong>Verify JSON</strong> above to test 12-point ECDSA recovery on Primus Labs' official signed fixture.
      </div>
    `;
    return;
  }

  for (const s of state.stamps) {
    const div = document.createElement('div');
    div.className = `ledger-item${state.activeStamp?.stampId === s.stampId ? ' active' : ''}`;
    const verdictTag = s.slaVerdict?.breached ? 'BREACHED' : 'COMPLIANT';
    div.innerHTML = `
      <div class="ledger-top">
        <span>${s.vulnId} · ${s.sourceKey.toUpperCase()}</span>
        <span style="color:${s.slaVerdict?.breached ? '#f87171' : '#34d399'}">${verdictTag}</span>
      </div>
      <div class="ledger-sub">${s.stampId} · ${s.mintedAtUtc.slice(0, 16).replace('T', ' ')} UTC</div>
    `;
    div.addEventListener('click', () => {
      void selectSealedStamp(s);
    });
    wrap.appendChild(div);
  }
}

async function loadLiveIntel(vulnId, resetClockToKev = false) {
  $('intelTitle').textContent = `Querying live HTTPS feeds for ${vulnId}…`;
  const policyId = $('policySelect').value;
  const exposure = $('exposureSelect').value;
  const policyLimitUsd = Number($('limitInput').value || 1000000);
  const noticeIso = resetClockToKev ? '' : fromInputToIso($('noticeStartInput').value) || '';
  const remIso = resetClockToKev ? '' : fromInputToIso($('remediatedInput').value) || '';

  const qs = new URLSearchParams({
    id: vulnId,
    policyId,
    exposure,
    policyLimitUsd: String(policyLimitUsd)
  });
  if (noticeIso) qs.set('noticeStartUtc', noticeIso);
  if (remIso) qs.set('remediatedAtUtc', remIso);

  const resp = await fetch(`/api/intel?${qs.toString()}`);
  const data = await resp.json();
  if (!resp.ok || !data.ok) {
    $('intelTitle').textContent = data.error || 'Failed to load vulnerability intelligence';
    return;
  }

  state.liveIntel = data.intel;
  const n = data.intel.normalized;
  state.selectedVulnId = data.intel.vulnId;
  updateEndpointPreview();

  $('intelCveId').textContent = data.intel.vulnId;
  $('intelTitle').textContent = n.title || data.intel.vulnId;
  $('intelDesc').textContent = n.description || 'No English advisory summary returned.';

  if (n.isCisaKev) {
    $('intelKevBadge').classList.remove('hidden');
    $('intelKevBadge').textContent = `CISA KEV · ADDED ${n.cisaExploitAdd}`;
  } else {
    $('intelKevBadge').classList.add('hidden');
  }

  if (n.ghsaId) {
    $('intelGhsaBadge').classList.remove('hidden');
    $('intelGhsaBadge').textContent = n.ghsaId;
  } else {
    $('intelGhsaBadge').classList.add('hidden');
  }

  $('intelCvssVal').textContent = n.cvssScore !== null ? n.cvssScore.toFixed(1) : 'N/A';
  $('intelCvssSev').textContent = n.cvssSeverity || 'UNSCORED';
  $('intelEpssVal').textContent =
    n.epssScore !== null ? `${(n.epssScore * 100).toFixed(2)}%` : 'N/A';
  $('intelEpssPct').textContent =
    n.epssPercentile !== null ? `${(n.epssPercentile * 100).toFixed(1)}th pct` : 'No EPSS';

  const metaBits = [];
  if (n.publishedAt) metaBits.push(`Published: ${String(n.publishedAt).slice(0, 10)}`);
  if (n.cisaActionDue) metaBits.push(`CISA Due Date: ${n.cisaActionDue}`);
  if (n.epssDate) metaBits.push(`EPSS Model: ${n.epssDate}`);
  if (n.patchedVersions?.length) {
    metaBits.push(
      `Patched: ${n.patchedVersions.map((p) => `${p.package}@${p.patchedVersion}`).slice(0, 2).join(', ')}`
    );
  }
  $('intelMetaRow').innerHTML = metaBits.map((b) => `<span>${b}</span>`).join('');

  if (resetClockToKev || !$('noticeStartInput').value) {
    $('noticeStartInput').value = toLocalDatetimeValue(data.sla.clockStartUtc);
  }

  if (!state.activeStamp || state.activeStamp.vulnId !== data.intel.vulnId) {
    $('activeReceiptBadge').className = 'mode-badge unverified';
    $('activeReceiptBadge').textContent = 'LIVE INTEL PREVIEW · NOT ZKTLS-SEALED';
    renderSlaVerdict(data.sla, false);
  }

  await runDriftComparison();
}

async function recalculateSlaPreview() {
  if (!state.liveIntel) return;
  const n = state.liveIntel.normalized;
  const resp = await fetch('/api/sla/evaluate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      policyId: $('policySelect').value,
      exposure: $('exposureSelect').value,
      policyLimitUsd: Number($('limitInput').value || 1000000),
      cvssScore: n.cvssScore,
      cvssSeverity: n.cvssSeverity,
      epssScore: n.epssScore,
      isCisaKev: n.isCisaKev,
      cisaExploitAdd: n.cisaExploitAdd,
      cisaActionDue: n.cisaActionDue,
      noticeStartUtc: fromInputToIso($('noticeStartInput').value),
      remediatedAtUtc: fromInputToIso($('remediatedInput').value)
    })
  });
  const data = await resp.json();
  if (data.ok) {
    renderSlaVerdict(data.sla, false);
  }
}

async function runDriftComparison() {
  if (!state.liveIntel) return;
  const n = state.liveIntel.normalized;
  const resp = await fetch('/api/sla/evaluate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      policyId: $('policySelect').value,
      cvssScore: n.cvssScore,
      epssScore: n.epssScore,
      isCisaKev: n.isCisaKev,
      baselineSnapshot: {
        cvssScore: Number($('driftBaseCvss').value || 0),
        epssScore: Number($('driftBaseEpss').value || 0) / 100,
        isCisaKev: $('driftBaseKev').value === 'true'
      },
      currentSnapshot: {
        cvssScore: n.cvssScore,
        epssScore: n.epssScore,
        isCisaKev: n.isCisaKev
      }
    })
  });
  const data = await resp.json();
  if (!data.drift) return;
  const d = data.drift;
  $('driftResultCard').innerHTML = `
    <strong>${d.driftDetected ? '⚠️ Retroactive Escalation Detected' : '✅ Stable Risk Profile'}</strong>
    <p style="margin-top:4px;color:var(--text-muted)">${d.auditFinding}</p>
    <div style="margin-top:8px;font-family:var(--mono);font-size:0.75rem">
      CVSS Δ: ${d.cvssDelta >= 0 ? '+' : ''}${d.cvssDelta} ·
      EPSS Δ: ${d.epssDeltaPctPts >= 0 ? '+' : ''}${d.epssDeltaPctPts} pct pts ·
      KEV Escalated: ${d.kevEscalated ? 'YES' : 'NO'}
    </div>
  `;
}

function showFeedback(type, html) {
  const box = $('mintFeedback');
  box.className = `feedback-banner ${type}`;
  box.innerHTML = html;
  box.classList.remove('hidden');
}

async function handleMintStamp() {
  const btn = $('btnMintStamp');
  btn.disabled = true;
  $('mintBtnText').textContent = '1/2 Solving SHA-256 PoW…';
  showFeedback('warn', 'Solving single-use browser SHA-256 Proof-of-Work challenge…');

  try {
    const chResp = await fetch('/api/pow/challenge', { method: 'POST' });
    const chData = await chResp.json();
    if (!chResp.ok || !chData.ok) {
      throw new Error(chData.error || 'Failed to issue PoW challenge');
    }

    const powNonce = await solveBrowserPow(chData.challenge.token, chData.challenge.difficulty);
    $('mintBtnText').textContent = '2/2 Running Primus proxytls…';
    showFeedback(
      'warn',
      `PoW solved (nonce <code>${powNonce}</code>). Running <code>PrimusCoreTLS.startAttestation(proxytls)</code> against <code>${state.selectedSource.toUpperCase()}</code>…`
    );

    const mintResp = await fetch('/api/stamps/mint', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        vulnId: $('vulnIdInput').value.trim(),
        sourceKey: state.selectedSource,
        recipient: state.walletAddress,
        auditorHandle: state.auditorHandle,
        policyId: $('policySelect').value,
        exposure: $('exposureSelect').value,
        policyLimitUsd: Number($('limitInput').value || 1000000),
        noticeStartUtc: fromInputToIso($('noticeStartInput').value),
        remediatedAtUtc: fromInputToIso($('remediatedInput').value),
        powToken: chData.challenge.token,
        powNonce
      })
    });

    const mintData = await mintResp.json();
    if (!mintResp.ok || !mintData.ok) {
      showFeedback('err', `<strong>Attestation Halted:</strong> ${mintData.error}`);
      return;
    }

    showFeedback(
      'ok',
      `<strong>Sealed Receipt ${mintData.stamp.stampId}:</strong> 12/12 ECDSA checks passed (signer <code>${mintData.stamp.recoveredSigner}</code>).`
    );
    await refreshLedger();
    await selectSealedStamp(mintData.stamp);
  } catch (err) {
    showFeedback('err', `<strong>Error:</strong> ${err.message || err}`);
  } finally {
    btn.disabled = false;
    $('mintBtnText').textContent = 'Stamp Live zkTLS Proof';
  }
}

async function refreshLedger() {
  const resp = await fetch('/api/stamps?limit=30');
  const data = await resp.json();
  if (data.ok) {
    state.stamps = data.stamps || [];
    renderLedgerList();
  }
}

async function loadSystemStatus() {
  const resp = await fetch('/api/status');
  const data = await resp.json();
  if (!data.ok) return;
  state.runtime = data;

  const p = data.primus;
  const dot = $('sdkDot');
  if (p.readyForLiveAttestation) {
    dot.className = 'status-dot ok';
    $('sdkBadgeText').textContent = `Primus Live (${p.backend.toUpperCase()}) · ${p.appIdPreview}`;
  } else {
    dot.className = 'status-dot warn';
    $('sdkBadgeText').textContent = `Primus SDK v${p.sdkVersion} (${p.backend.toUpperCase()}) · Needs .env Keys`;
  }

  $('metricStorageMode').textContent = data.storage.durableCloud ? 'Vercel Blob' : 'Local JSON Ledger';
  renderCuratedChips(data.curatedVulns || []);

  $('sdkInspectorGrid').innerHTML = `
    <div class="stat-box"><span>Core SDK Runtime</span><strong>v${p.sdkVersion} (${p.backend.toUpperCase()} proxytls)</strong></div>
    <div class="stat-box"><span>Pinned Production Signer</span><strong class="mono-sm">${p.padoVerifierAddress}</strong></div>
    <div class="stat-box"><span>Credentials Status</span><strong>${p.readyForLiveAttestation ? `Live (${p.appIdPreview})` : 'Unconfigured (.env)'}</strong></div>
    <div class="stat-box"><span>Base / Base Sepolia Verifier</span><strong class="mono-sm">${p.primusContracts['base-sepolia']}</strong></div>
    <div class="stat-box"><span>BNB Chain Verifier</span><strong class="mono-sm">${p.primusContracts.bnb}</strong></div>
    <div class="stat-box"><span>Quota Guard</span><strong>PoW ${data.quota.powDifficulty} zeros · ${data.quota.globalUsed}/${data.quota.dailyGlobalCap} today</strong></div>
  `;
}

function wireEvents() {
  $('vulnLookupForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const id = $('vulnIdInput').value.trim();
    if (id) void loadLiveIntel(id, true);
  });

  document.querySelectorAll('.source-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.source-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      state.selectedSource = btn.dataset.source;
      updateEndpointPreview();
    });
  });

  document.querySelectorAll('.pill-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const preset = btn.dataset.preset;
      const now = Date.now();
      if (preset === 'compliant') {
        const start = new Date(now - 36 * 3600 * 1000);
        const end = new Date(now - 6 * 3600 * 1000);
        $('noticeStartInput').value = toLocalDatetimeValue(start.toISOString());
        $('remediatedInput').value = toLocalDatetimeValue(end.toISOString());
      } else if (preset === 'open') {
        const start = new Date(now - 12 * 3600 * 1000);
        $('noticeStartInput').value = toLocalDatetimeValue(start.toISOString());
        $('remediatedInput').value = '';
      } else if (preset === 'breach') {
        const start = new Date(now - 90 * 24 * 3600 * 1000);
        $('noticeStartInput').value = toLocalDatetimeValue(start.toISOString());
        $('remediatedInput').value = '';
      }
      void recalculateSlaPreview();
    });
  });

  ['policySelect', 'exposureSelect', 'limitInput', 'noticeStartInput', 'remediatedInput'].forEach((id) => {
    $(id).addEventListener('change', () => void recalculateSlaPreview());
  });

  $('btnRecalcSla').addEventListener('click', () => void recalculateSlaPreview());
  $('btnMintStamp').addEventListener('click', () => void handleMintStamp());
  $('btnRunDrift').addEventListener('click', () => void runDriftComparison());
  $('btnRefreshLedger').addEventListener('click', () => void refreshLedger());

  // Tabs
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.tab-pane').forEach((p) => p.classList.add('hidden'));
      btn.classList.add('active');
      $(btn.dataset.tab).classList.remove('hidden');
    });
  });

  $('btnDownloadJson').addEventListener('click', () => {
    if (!state.activeStamp) return;
    const blob = new Blob([JSON.stringify(state.activeStamp, null, 2)], {
      type: 'application/json'
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${state.activeStamp.stampId}_${state.activeStamp.vulnId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  $('btnReverifyActive').addEventListener('click', () => {
    if (state.activeStamp) void selectSealedStamp(state.activeStamp);
  });

  $('btnCopyRawJson').addEventListener('click', () => {
    navigator.clipboard.writeText($('rawJsonViewer').textContent || '');
  });

  // Modals
  const openModal = (id) => $(id).classList.remove('hidden');
  const closeModal = (id) => $(id).classList.add('hidden');

  document.querySelectorAll('.modal-close').forEach((btn) => {
    btn.addEventListener('click', () => closeModal(btn.dataset.close));
  });

  $('btnOpenVerifyModal').addEventListener('click', () => openModal('verifyModal'));
  $('btnConnectWallet').addEventListener('click', () => openModal('walletModal'));

  const openContractInspector = async () => {
    openModal('contractModal');
    const resp = await fetch('/api/contract');
    const data = await resp.json();
    if (data.ok) {
      $('contractCodeViewer').textContent = data.source;
    }
  };
  $('btnOpenContractModal').addEventListener('click', () => void openContractInspector());
  $('btnSdkStatus').addEventListener('click', () => void openContractInspector());

  $('btnCopyContract').addEventListener('click', () => {
    navigator.clipboard.writeText($('contractCodeViewer').textContent || '');
  });

  // Standalone Verifier actions
  $('btnLoadActiveIntoVerifier').addEventListener('click', () => {
    if (!state.activeStamp) {
      $('verifierJsonInput').value = JSON.stringify(
        { notice: 'No active VulnStamp receipt selected yet. Click "Load Official Primus Signed Fixture" to test real ECDSA verification right now!' },
        null,
        2
      );
      return;
    }
    $('chkAllowTestSigner').checked = false;
    $('verifierJsonInput').value = JSON.stringify(state.activeStamp, null, 2);
  });

  $('btnLoadOfficialFixture').addEventListener('click', async () => {
    const resp = await fetch('/official-primus-fixture.json');
    const txt = await resp.text();
    $('chkAllowTestSigner').checked = true;
    $('verifierJsonInput').value = txt;
  });

  $('btnTamperSignature').addEventListener('click', () => {
    const raw = $('verifierJsonInput').value.trim();
    if (!raw) return;
    try {
      const obj = JSON.parse(raw);
      const att = obj.attestation || obj;
      if (Array.isArray(att.signatures) && att.signatures[0]) {
        const s = att.signatures[0];
        const mid = 20;
        const flipped = s[mid] === 'a' ? 'b' : 'a';
        att.signatures[0] = s.slice(0, mid) + flipped + s.slice(mid + 1);
        $('verifierJsonInput').value = JSON.stringify(obj, null, 2);
      }
    } catch {
      // Ignore invalid JSON
    }
  });

  $('fileUploadJson').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    $('verifierJsonInput').value = await file.text();
  });

  $('btnRunStandaloneVerify').addEventListener('click', async () => {
    const box = $('standaloneVerifyResult');
    box.classList.remove('hidden');
    let parsed;
    try {
      parsed = JSON.parse($('verifierJsonInput').value);
    } catch {
      box.innerHTML = `<div class="feedback-banner err">Malformed JSON payload.</div>`;
      return;
    }

    const allowTest = $('chkAllowTestSigner').checked;
    const resp = await fetch('/api/proof/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        receipt: parsed,
        allowOfficialTestSigner: allowTest,
        allowAnyHttpsHost: allowTest
      })
    });
    const data = await resp.json();
    const audit = data.audit;
    if (!audit) {
      box.innerHTML = `<div class="feedback-banner err">${data.error || 'Verification failed'}</div>`;
      return;
    }

    box.innerHTML = `
      <div class="feedback-banner ${audit.valid ? 'ok' : 'err'}" style="margin-bottom:10px">
        <strong>${audit.valid ? '✅ VERIFIED' : '❌ REJECTED (FAIL-CLOSED)'} — ${audit.passedCount}/${audit.totalChecks} Checks Passed</strong><br/>
        Trust Domain: <code>${audit.trustDomain}</code> · Recovered Signer: <code>${audit.recoveredSigner || 'NONE'}</code>
      </div>
      <div id="standaloneChecklist" class="checklist-grid"></div>
    `;
    renderAuditChecklist('standaloneChecklist', audit);
  });

  // Wallet & Auditor identity binding
  $('btnSignEvmWallet').addEventListener('click', async () => {
    if (!window.ethereum) {
      alert('No injected EVM wallet detected. Enter an auditor handle or EVM address below instead.');
      return;
    }
    try {
      const accounts = await window.ethereum.request({ method: 'eth_requestAccounts' });
      const addr = accounts?.[0];
      if (!addr) return;
      const challenge = `VulnStamp Auditor Session Binding\nAddress: ${addr}\nTimestamp: ${new Date().toISOString()}`;
      await window.ethereum.request({
        method: 'personal_sign',
        params: [challenge, addr]
      });
      state.walletAddress = addr;
      state.auditorHandle = shortAddr(addr);
      localStorage.setItem('vulnstamp_wallet', addr);
      localStorage.setItem('vulnstamp_handle', state.auditorHandle);
      updateIdentityUI();
      closeModal('walletModal');
    } catch (err) {
      alert(`Wallet signature cancelled: ${err.message || err}`);
    }
  });

  $('btnSaveAuditorHandle').addEventListener('click', () => {
    const val = $('auditorHandleInput').value.trim();
    if (!val) return;
    if (/^0x[0-9a-fA-F]{40}$/.test(val)) {
      state.walletAddress = val;
      state.auditorHandle = shortAddr(val);
    } else {
      state.auditorHandle = val.slice(0, 40);
    }
    localStorage.setItem('vulnstamp_wallet', state.walletAddress);
    localStorage.setItem('vulnstamp_handle', state.auditorHandle);
    updateIdentityUI();
    closeModal('walletModal');
  });

  $('btnClearIdentity').addEventListener('click', () => {
    state.walletAddress = '0x0000000000000000000000000000000000000000';
    state.auditorHandle = 'guest';
    localStorage.removeItem('vulnstamp_wallet');
    localStorage.removeItem('vulnstamp_handle');
    updateIdentityUI();
    closeModal('walletModal');
  });
}

async function boot() {
  updateIdentityUI();
  updateEndpointPreview();
  wireEvents();
  await Promise.all([loadSystemStatus(), refreshLedger(), loadLiveIntel(state.selectedVulnId, true)]);
}

void boot();
