# DeskSeam v0.3.0

**Deterministic host-side control plane, portable multi-model Action IR, 2D IFC firewall, MCP server, Manifest V3 Chrome Guard, and verifiable `.cuatrace` v2 audit suite for Computer Use Agents.**

- Interactive live workbench: [seruken.io/computer-use](https://seruken.io/computer-use)
- Zero external runtime dependencies: Pure-ESM JavaScript (`js/src/` — zero `node:*` imports for browser/Node parity) + Pure-stdlib Python 3.10+ (`python/deskseam/` with `py.typed`)
- First-class runtime integrations: **Standalone JSON-RPC MCP Server (`deskseam-mcp`)**, **OpenAI / Anthropic / Gemini / LangGraph Adapters**, **Declarative JSON Policy Packs**, **Manifest V3 Chromium Extension (`extensions/deskseam-chrome/`)**, and **Offline Ed25519 + Deterministic CBOR Verifier**.

---

## Positioning & Prior Art

Research systems such as **CaMeL-NOVA**, **Microsoft FIDES**, **Secure-CUA** (`arXiv:2610.09469`), and **SA-CUA** (`arXiv:2610.18508`) study capability-based IFC and decoupled security wrappers, while evaluations such as **RedTeamCUA / RTC-Bench** (216 scenarios), **OS-Harm** (150 tasks), and **VPI-Bench** (ICLR 2026) measure attack success under adversarial UI inputs. DeskSeam complements vendor safety classifiers with a **deterministic, portable host control plane** sitting cleanly between *any* computer-use model (OpenAI CUA, Anthropic `computer_20250124`, Gemini `0-999`, UI-TARS-1.5, OpenCUA, Qwen3-VL, Holo4) and OS actuation.

---

## Architecture Overview (Three Isolation Planes)

1. **Plane 1 — Visual Inference & Dialect Adapter (`vLLM` / `SGLang` / Hosted APIs):**
   - Portable Action IR v1 (`spec/action-ir.v1.schema.json`) translating 9 model & provider dialects plus **AX-vs-Pixel Perception Fusion** (`analyzePerceptionFusion`) detecting phantom AX nodes, opaque canvas overlays, and spoofed `password_text` controls.
   - Taint-coupled GBNF constrained decoding (`grammar.js`) removing `bash` productions whenever integrity `< I2_TRUSTED_APP`.
2. **Plane 2 — Deterministic Host Control Plane (`deskseam`):**
   - **Gate 1 (UTS #51 RGI-Safe Unicode + Telemetry):** Exempts valid RGI flags (`🏴󠁧󠁢󠁳󠁣󠁴󠁿`), RGI ZWJ emoji (`👨‍👩‍👧‍👦`, `🏳️‍🌈`), balanced BiDi isolates (`RLI…PDI`), Persian/Hindi ZWNJ, and CJK fullwidth punctuation while stripping hidden tags/VS smuggling/unsafe BiDi overrides. (`VPI_PATTERNS` is English-literal telemetry — Gate 2 enforces boundaries.)
   - **Gate 2 (Formal 2D `(C, I)` IFC Lattice):** Uses `(origin, surfaceId)` principals so UGC subtrees & URL `#fragments` on allowlisted domains (`github.com`) clamp to `I0_UNTRUSTED_WEB`; enforces `C3_SECRET` allowlists across all network-sink roles (`ROLE_NETWORK_SINK`, unknown roles default network-capable).
   - **Gate 3 (`±12px` Halo & Cryptographic Consent TOCTOU):** Replaces bare zone-ID sets with one-shot SHA-256 `bindConsent` / `verifyBeforeActuate` tokens bound to `{zoneId, bboxHash, patchHash64, stepIndex, origin, action, nonce}`, input-frozen Verifiable Action Cards, and rubber-stamp approval fatigue detection (`evaluateApprovalFatigue`).
   - **Gate 4 (Fail-Closed Tri-State TOCTOU):** `PASS / UNVERIFIED / FAIL`. Missing or `00000000` frame hashes never pass green — resolving to `UNVERIFIED -> CONFIRM` (or `BLOCK` under `strictUnverified: true`).
   - **Gate 5 (Full-IR Scrubbing, 3-of-3 Secret Broker, Stack Z-Order & IDNA Guard):** Recursively scans & scrubs `text`, CoT `thought`, `targetLabel`, `keys[]`, and `rawInput`; requires 3-of-3 Channel B proof (`canonicalOrigin && isSecureField && pidVerified`); sorts overlapping windows by explicit `stackIndex`; rejects mixed-script IDNA homographs (`https://gіthub.com`) and missing-delimiter URLs (`https:github.com`).
   - **Anti-Gaming Posture:** Any `BLOCK` floors `posture = 0`; bypassed gates cost `-20`, unverified gates cost `-15`.
   - **Tamper-Evident Ledger (`.cuatrace` v2) & Compliance:** RFC-8785 JCS + Deterministic CBOR (`RFC 8949 §4.2`), salted commitments (`commitSaltedField`), GDPR Art. 17 tombstones (`appendTombstone`), and Tracekit Ed25519 offline verification (`deskseam checkpoint` / `deskseam verify`).
3. **Plane 3 — Kernel-Isolated Desktop Guest (`sandbox/`):**
   - Pure-stdlib `ctypes` Linux **Landlock LSM** (`ABI v1–v5`), **seccomp-bpf**, **DNS-pinning anti-rebinding proxy**, and additive host-safe `nftables`.

---

## Integrations & Extensions

- **MCP Server (`deskseam-mcp`):** Zero-dependency stdio JSON-RPC 2.0 server (`js/bin/deskseam-mcp.js` and `python -m deskseam.mcp_server`) exposing 6 DeskSeam tools to Claude Code, Cursor, or LangGraph.
- **Chrome MV3 Guard (`extensions/deskseam-chrome/`):** Loadable Chromium extension highlighting live DOM UGC taint subtrees, `#fragment` payloads, mixed-script IDNA hosts, and spoofed password inputs.
- **Declarative Policy Packs (`policies/sovereign-default.json`):** Extensible JSON governance rules mapped to **CSA Agentic AICM**, **ISO/IEC 42001**, **SOC 2**, **GDPR**, and **EU AI Act (Reg. 2026/1744)** ([`docs/COMPLIANCE-MAPPING.md`](docs/COMPLIANCE-MAPPING.md)).

---

## What DeskSeam Does NOT Protect Against

1. **Paraphrased or Non-English VPI Without Privileged Sinks:** `VPI_PATTERNS` and `SHELL_DANGER_RE` in Gate 1 are English-literal telemetry regexes. **Gate 2 (IFC tainting) is the security boundary**, not Gate 1 prose matching.
2. **Same-Display X11 Keylogging:** Even with per-session `xauth`, X11 shares input across clients on one `DISPLAY`. Deploy sensitive workloads under **Wayland `libei` / RemoteDesktop** or dedicated per-agent VMs.
3. **Landlock Abstract Unix Sockets:** Landlock ABI v1–v5 mediates filesystem paths, not abstract Unix sockets or SysV IPC unless isolated inside network/IPC namespaces.
4. **Strings Shorter Than 6 Characters:** `exactVaultScrub` skips strings shorter than `MIN_VAULT_SCRUB_LENGTH = 6` to avoid redacting benign tokens.
5. **Unverified Caller Scenes:** If `scene.toctou` or `scene.windows` are omitted or forged without CDP/OS compositor backing, Gate 4 resolves `UNVERIFIED` rather than trusting caller omissions; pair with `analyzePerceptionFusion` and OS compositor checks.
6. **Self-Reported Conformance Boundaries:** The 24-case **DeskSeam Gate Conformance Suite** verifies deterministic regressions with **Wilson 95% CIs**, baselines, and `KNOWN_LIMITATIONS` (`KL-01`, `KL-02`), and is a deterministic unit conformance suite — not an open-ended OSWorld/RTC-Bench frontier adversarial benchmark.

---

## Quickstart

### JavaScript / Node 22 CLI & MCP
```bash
node js/bin/deskseam.js secbench --format json
node js/bin/deskseam.js coords --width 1280 --height 720 --factor 32
node js/bin/deskseam.js checkpoint trace.json --gen-key ./keys --out checkpoint.json
node js/bin/deskseam.js verify trace.json --checkpoint checkpoint.json --pubkey ./keys/checkpoint.pub.pem
node js/bin/deskseam-mcp.js
```

### Python 3.10+ Package & Offline Suites
```bash
PYTHONPATH=python python3 -m deskseam secbench --format json
PYTHONPATH=python python3 -m deskseam.mcp_server
node --test js/test/*.test.js
PYTHONPATH=python python3 -m unittest discover -s python/tests -v
```
