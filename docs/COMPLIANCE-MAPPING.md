# DeskSeam Compliance & Governance Mapping (`v0.3.0`)

DeskSeam emits machine-verifiable artifacts (`.cuatrace` v2, Deterministic CBOR `RFC 8949 §4.2`, detached Ed25519 Tracekit checkpoints, GDPR Art. 17 tombstones, SARIF 2.1.0, and declarative policy packs) engineered to satisfy multi-framework audit requirements without trusting VLM prose.

## 1. Framework Control Matrix

| Framework | Control ID | Requirement Summary | DeskSeam Technical Evidence & Module |
|---|---|---|---|
| **CSA Agentic AICM** | `IVS-AG-01` | Input validation & prompt/pixel injection isolation | Gate 1 UTS #51 RGI-safe Unicode pipeline (`unicode.js` / `unicode_sec.py`), Gate 2 2D IFC `(origin, surfaceId)` tainting, GBNF shell removal (`grammar.js`) |
| **CSA Agentic AICM** | `IAM-AG-02` | Non-human credential & delegation least privilege | Gate 5 Dual-Channel 3-of-3 Secret-Blind Broker (`broker.js`: origin + `isSecureField` + PID), never exposing raw secrets to VLM CoT |
| **CSA Agentic AICM** | `SEF-AG-01` | Sensitive data exfiltration containment | `ROLE_NETWORK_SINK` + `C3_SECRET` egress allowlist, DNS-pinning anti-rebinding proxy, `nftables` IMDS block |
| **CSA Agentic AICM** | `GRC-AG-01` / `02` | Human-in-the-loop oversight & approval fatigue guard | Verifiable Action Cards (`consent.js`: `inputFrozen`, cryptographic `bindConsent` TOCTOU token) + `evaluateApprovalFatigue` (`<=2` median / `<=5` p95) |
| **CSA Agentic AICM** | `LOG-AG-01` | Immutable agent decision provenance & replay | `.cuatrace` v2 hash chain + Merkle root + Deterministic CBOR (`cbor.js`) + Ed25519 checkpoints + `diffTraces` |
| **ISO/IEC 42001** | `A.6.2.8` | AI event logging, traceability & human oversight | Verdict-final ledger records (`gateStatuses`, `descriptorHash`, `ifcLabel`), salted field commitments |
| **ISO/IEC 27001** | `A.8.15–A.8.17` | Tamper-evident logging & independent verification | Offline third-party `deskseam verify --checkpoint ... --pubkey ...` + RFC-3161 TSA slot |
| **SOC 2 Type II** | `CC7.1 / CC7.2` | Security event detection & preventative gating | Fail-closed tri-state (`PASS / UNVERIFIED / FAIL`), declarative JSON Policy Pack (`POL-001..003`), SARIF CI gates |

## 2. EU AI Act (Regulation (EU) 2026/1744 — Digital Omnibus Timeline) & GDPR

- **EU AI Act Timeline:**
  - **Article 50 transparency & machine-readable provenance obligations:** Active **August 2, 2026** — DeskSeam satisfies provenance logging via `.cuatrace` v2 + Tracekit Ed25519 checkpoints (`deskseam.cuatrace/v2`).
  - **Annex III High-Risk AI Systems obligations (per Digital Omnibus amending Regulation 2026/1744):** Effective **December 2, 2027** — Article 12 automatic event recording and Article 14 human oversight map directly to `bindConsent` Verifiable Action Cards (`inputFrozen: true`), `evaluateApprovalFatigue`, and fail-closed `UNVERIFIED -> CONFIRM` gating.
- **GDPR (Articles 5, 9, 17, 35):**
  - **Data Minimization & Erasure (Art. 5 / Art. 17):** Rather than breaking immutable audit chains when screenshots or PII strings must be erased, DeskSeam commits **salted per-field SHA-256 hashes** (`commitSaltedField`) plus decoupled content-addressed `blobRefs`. Erasure deletes the underlying screenshot/blob and appends an immutable hash-chained `GDPR_ART17_TOMBSTONE` entry (`appendTombstone`), preserving full chain verification (`verifyLedger` -> `valid: true`).
  - **DPIA Ready (Art. 35):** Deterministic 2D IFC + offline Ed25519 verification eliminate third-party telemetry transmission of desktop pixels.

## 3. Sovereign Cloud Differentiation (GCC / GCC High / DoD IL5 vs. Hosted Agents)

Unlike SaaS computer-use platforms that route desktop screenshots and keystrokes through vendor-hosted multi-tenant model endpoints, DeskSeam's Plane 1 (air-gapped `vLLM`/`SGLang` weights) + Plane 2 (`zero-dep` control plane) + Plane 3 (`Landlock`/`seccomp`/DNS-pinning proxy) runs **100% inside air-gapped sovereign VPCs, AWS GovCloud, Azure Government (GCC / GCC High / DoD), or offline SCIF infrastructure** with zero external telemetry callbacks.
