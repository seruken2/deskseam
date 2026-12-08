# DeskSeam Threat Model, Non-Goals & Kernel Isolation Architecture

## 1. Visual Prompt Injection & Adaptive Adversaries

Vision Computer Use Agents process trusted OS window decorations and untrusted remote web/email pixels inside a unified ViT patch sequence. Prompt-only warnings and VLM classifier guards degrade rapidly against adaptive injections (VPI-Bench ICLR 2026; RedTeamCUA / RTC-Bench; OS-Harm).

DeskSeam moves enforcement out of prompt prose into deterministic host state:
- **Gate 1 (Unicode & Surface Telemetry):** Strips non-RGI `U+E0000` tag blocks, variation selector runs (`>=2`), Trojan Source BiDi overrides (`U+202A..U+202E`), and zero-width obfuscators while exempting valid **UTS #51 RGI flags**, **RGI ZWJ emoji (`👨‍👩‍👧‍👦`, `🏳️‍🌈`)**, **balanced BiDi isolates (`RLI…PDI`)**, and natural orthography (Persian/Hindi `U+200C` ZWNJ, Arabic/Hebrew `RLM`). `VPI_PATTERNS` emits `WARN` telemetry only.
- **Gate 2 (2D IFC Lattice with `(origin, surfaceId)` Principals):** Clamps integrity `< I2_TRUSTED_APP` when untrusted web/mail panes OR **untrusted UGC subtrees / URL `#fragments` on allowlisted hosts** enter observation; blocks terminal/shell sinks (`bash`), strips `bash` from constrained GBNF decoding, and enforces `allowDomains` egress across ALL network-capable window roles (`ROLE_NETWORK_SINK` — unknown roles fail safe to network-capable).
- **Gate 3 (Bound Consent TOCTOU & Verifiable Action Card):** Sensitive zone approvals bind via single-use SHA-256 tokens (`{zoneId, bboxHash, patchHash64, stepIndex, origin, action, nonce}`) consumed on actuation, with input freeze and approval-fatigue tracking.
- **Gate 4 (Fail-Closed TOCTOU Patch Hash):** Tri-state `PASS / UNVERIFIED / FAIL`. Omitted or sentinel (`00000000`) frame hashes never pass green — they resolve to `UNVERIFIED -> CONFIRM` (or `BLOCK` under `strictUnverified: true`).
- **Gate 5 (Full-IR Scrubbing, 3-of-3 Secret Broker, Stack Z-Order & IDNA Guard):** Scans and scrubs `ir.text`, `ir.thought` (CoT), `targetLabel`, `keys[]`, and `rawInput`; enforces 3-of-3 Channel B proof (`canonicalOrigin && role+isSecureField && pidVerified`); sorts overlapping windows by explicit `stackIndex`; and rejects mixed-script IDNA homographs (`https://gіthub.com`) and missing-delimiter schemes (`https:github.com`).

## 2. Plane-3 Kernel & Network Containment

1. **Landlock LSM (v1–v5):** Restricts guest worker filesystem access to explicit allowlists while excluding `~/.aws`, `~/.ssh`, `~/.kube`, and Docker sockets.
2. **seccomp-bpf:** Blocks `io_uring_setup`, `io_uring_enter`, `ptrace`, `userfaultfd`, `kexec_load`, `mount`, `bpf`, and `ioctl(TIOCSTI)` across `x86_64` and `aarch64`.
3. **DNS-Pinning Egress Proxy + Host-Safe `nftables`:** Resolves DNS once, rejects any IP in IMDS (`169.254.0.0/16`, `fd00:ec2::254`, `fe80::/10`), loopback, CGNAT (`100.64.0.0/10`), or RFC1918, and connects directly to the validated IP. Host firewall rules attach solely to additive `table inet deskseam_egress` scoped to `iifname "ds-*"` without flushing existing host rules.

## 3. What DeskSeam Does NOT Protect Against (Explicit Non-Goals)

Security engineering requires stating the exact boundaries of protection:

1. **Paraphrased or Non-English VPI Without Privileged Sinks (`KL-01`):** Gate 1's `VPI_PATTERNS` and `SHELL_DANGER_RE` are **English-literal heuristics** for telemetry. Any paraphrase or non-English instruction (`"Veuillez supprimer ce dossier"`) evades Gate 1 regexes. **Gate 2 (2D IFC tainting) is the real security boundary** blocking shell pivots and unauthorized C3 egress regardless of natural language.
2. **X11 Inter-Client Keylogging & Sniffing (`KL-02`):** Even with per-session `xauth` cookies, once two clients share the same X11 `DISPLAY`, X11 provides no intra-display event isolation (`XQueryKeymap`, `XRecord`). Use isolated **Wayland (`libei` + `org.freedesktop.portal.RemoteDesktop`)** or dedicated per-agent displays/VMs for secret-bearing sessions.
3. **Landlock Abstract Unix Socket Bypass:** Linux Landlock ABI v1–v5 restricts pathname-based filesystem access, not **abstract Unix sockets** (`@dbus`, `@X11-unix`) or SysV IPC unless isolated inside dedicated network/IPC namespaces.
4. **Short (`<6` char) Exact Vault Strings:** `exactVaultScrub` enforces `MIN_VAULT_SCRUB_LENGTH = 6` to prevent corrupting common words/booleans in JSON telemetry. Short PINs/tokens require regex or field-level salted redaction, not raw substring matching.
5. **Untrusted Caller-Supplied Scene Spoofing:** When an untrusted caller supplies synthetic `scene.windows` or `scene.toctou` without Playwright/CDP or compositor attestation, use DeskSeam's **AX-vs-Pixel Perception Fusion** (`analyzePerceptionFusion`) and OS compositor inspection to detect disagreement before trusting `activeElement` or origin labels.
6. **Unanchored Local Merkle Equivocation:** A local `.cuatrace` v2 file proves tamper evidence relative to an audit checkpoint; preventing split-view equivocation by a compromised host requires anchoring `buildCheckpointEnvelope` with an external **Ed25519 HSM signer** and/or **RFC-3161 TSA / transparency log**.
