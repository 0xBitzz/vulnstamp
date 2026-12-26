# VulnStamp — Cryptographic Zero-Day Exploitability & Cyber-Insurance SLA Proof Ledger

**Powered by Primus Labs zkTLS (`@primuslabs/zktls-core-sdk` v0.3.9 WASM `proxytls` + Solidity `IPrimusZKTLS`)**

- **Live Production App:** [https://vulnstamp.vercel.app](https://vulnstamp.vercel.app)
- **GitHub Repository:** [https://github.com/0xBitzz/vulnstamp](https://github.com/0xBitzz/vulnstamp)
- **Base Sepolia Registry Contract:** [`0xC3f8Aaeb8d7eEa7e68789a1079b9AF7316f5fcA7`](https://sepolia.basescan.org/address/0xC3f8Aaeb8d7eEa7e68789a1079b9AF7316f5fcA7)
- **On-Chain Anchor Tx (`CVE-2024-21762`):** [`0xac7f0af0...c1e1b`](https://sepolia.basescan.org/tx/0xac7f0af0cb181896fa016f2c5d4ad5e8fffa815dbe6dfa6d9f0a07c7354c1e1b)
- **Submission Portfolio PDF:** [`docs/VulnStamp-Primus-Builder-Submission.pdf`](./docs/VulnStamp-Primus-Builder-Submission.pdf)

VulnStamp converts live HTTPS vulnerability intelligence responses from **FIRST.org (EPSS)**, **NIST NVD v2.0 + CISA KEV**, **GitHub Security Advisories (GHSA)**, and **Google OSV.dev** into independently verifiable, ECDSA-signed cryptographic receipts—paired with a deterministic **Cyber-Insurance & Regulatory Remediation SLA Verdict Engine**.

---

## 1. Problem Statement & Practical Utility

During post-breach forensics, cyber-insurance claim disputes, and SOC 2 / FedRAMP / PCI-DSS audits, security teams and underwriters routinely clash over two moving targets:
1. **Retroactive Risk Escalation:** CVSS base scores are re-graded weeks after disclosure, EPSS 30-day exploitation probabilities shift daily, and CISA Known Exploited Vulnerabilities (KEV) mandates are added mid-incident. Judging an organization's historical patch response using *today's* escalated score unfairly triggers cyber-insurance negligence exclusions.
2. **Untrusted Evidence:** Screenshots of NVD, CISA, or EPSS dashboards are trivially altered and rejected by claims adjusters and external auditors.

**VulnStamp solves both:**
- Queries pinned `200 OK` HTTPS JSON feeds inside a Primus `proxytls` attestation session (`TLS 1.2 · ECDHE-RSA-AES128-GCM-SHA256`, `Accept-Encoding: identity`).
- Extracts and cryptographically signs exact `JSONPath` fields (`epssScore`, `epssPercentile`, `cvssBaseScore`, `cisaExploitAdd`, `cisaActionDue`) bound to the auditor's EVM wallet and policy context (`additionParams.stampContextHash`).
- Evaluates remediation SLA compliance and **Cyber-Insurance Claim Haircut / Eligible Payout (USD)** across 5 frameworks (**Cyber-Insurance Ransomware Rider**, **CISA BOD 22-01**, **PCI-DSS v4.0 Req 6.3.3**, **SOC 2 Type II**, **EU DORA / NIS2**).
- Anchors verified receipts on-chain via [`contracts/VulnStampRegistry.sol`](./contracts/VulnStampRegistry.sol) calling Primus Labs' deployed `IPrimusZKTLS` contract (`0xCE7cefB3B5A7eB44B59F60327A53c9Ce53B0afdE` on Base & Base Sepolia).

---

## 2. Four-Stage Primus zkTLS Verification Pipeline

```text
[01 PRE-FLIGHT & POW]       [02 ZKTLS ATTEST]          [03 12-POINT AUDIT]        [04 SEAL & SLA VERDICT]
SSRF allowlist check  --->  PrimusCoreTLS (WASM)  --->  Solidity ABI pack +  --->  Anti-replay lock (409)
+ single-use SHA-256        proxytls GET JSON           secp256k1 ecrecover        + SLA & payout math
  browser PoW guard         + dynamic JSONPaths         against 0x5Ed3...C14d      + Vercel Blob / JSON
```

---

## 3. Five-Layer Security & Quota Hardening

| Layer | Implementation | Verified Behavior |
| :--- | :--- | :--- |
| **Pinned Fail-Closed Signer** | [`lib/proof.mjs`](./lib/proof.mjs) (`runTwelvePointAudit`) | Reconstructs Solidity `abi.encodePacked` Keccak-256 digest and enforces `ecrecover == 0x5Ed3176045F68617B0958a61ac1868875C98C14d`. Any 1-byte edit fails closed (`HTTP 400`). |
| **SSRF Authority Guard** | [`lib/sources.mjs`](./lib/sources.mjs) (`assertSafeAttestationUrl`) | Blocks private/loopback/link-local IPs (`127.x`, `10.x`, `169.254.x`, `::1`), non-443 ports, HTTP, and any domain outside `api.first.org`, `services.nvd.nist.gov`, `api.github.com`, and `api.osv.dev`. |
| **Anti-Replay Digest Lock** | [`lib/store.mjs`](./lib/store.mjs) & [`VulnStampRegistry.sol`](./contracts/VulnStampRegistry.sol) | Claims each `evidenceDigest` once; duplicate submissions return `HTTP 409 Conflict` (and revert with `ReplayDetected` on-chain). |
| **Browser SHA-256 PoW & Quota** | [`lib/quota.mjs`](./lib/quota.mjs) | Single-use HMAC-signed PoW challenge bound to client IP + cooldown & daily caps protect Primus `appId` quota. |
| **Honest Trust Domains** | UI + API (`LIVE_UNATTESTED_INTEL_PREVIEW` vs `VERIFIED ZKTLS`) | Zero-quota live previews and historical Primus test fixtures are explicitly separated from production receipts—zero fabricated signatures. |

---

## 4. Quickstart (Local & Vercel)

### 1. Install dependencies
```bash
npm install
```
*(Note: `.npmrc` sets `ignore-scripts=true` so `@primuslabs/zktls-core-sdk` uses its portable WASM `proxytls` backend cleanly on macOS, Linux, and Vercel Serverless without native C++ build dependencies.)*

### 2. Configure `.env`
Copy `.env.example` to `.env` and add your Primus credentials from [https://dev.primuslabs.xyz](https://dev.primuslabs.xyz):
```bash
cp .env.example .env
```
```env
PRIMUS_APP_ID=0xYourPrimusAppId
PRIMUS_APP_SECRET=0xYourPrimusAppSecret
# Optional for Vercel cloud persistence:
BLOB_READ_WRITE_TOKEN=
```

### 3. Run automated test suites (9/9 suites)
```bash
npm test
```

### 4. Start the application
```bash
npm start
# Open http://localhost:3000
```

---

## 5. 30-Second Reviewer Verification Checklist

1. **Inspect Live Multi-Authority CVE Intel (Zero Config):** Open `http://localhost:3000` and click between **Log4Shell (`CVE-2021-44228`)**, **XZ Backdoor (`CVE-2024-3094`)**, and **PAN-OS (`CVE-2024-3400`)** to inspect live FIRST EPSS, NIST CVSS, and CISA KEV mandates.
2. **Test Cyber-Insurance SLA & Retroactive Drift Math:** Toggle between **48h Patched (Pass)** and **90d Delayed Breach** in Step 2, or open the **Retroactive Drift Simulator** tab in Step 3.
3. **Verify Real Primus ECDSA Cryptography & Forgery Rejection:** Click **Verify JSON** in the topbar → click **Load Official Primus Signed Fixture** → click **Run 12-Point Cryptographic Verification** (`12/12 PASS`). Then click **Mutate 1 Byte (Tamper Test)** and re-run to observe fail-closed rejection (`HTTP 400`).
4. **Mint a Live Primus zkTLS Proof:** With `PRIMUS_APP_ID` and `PRIMUS_APP_SECRET` set in `.env`, click **Stamp Live zkTLS Proof** to solve the browser SHA-256 PoW, run `PrimusCoreTLS.startAttestation(proxytls)`, and download the portable `.json` receipt.
