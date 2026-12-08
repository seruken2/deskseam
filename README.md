# DeskSeam v0.2.0

**Deterministic control plane, IEEE-754 coordinate geometry, Formal 2D Information-Flow Control firewall, `CUA-SecBench`, `.cuatrace` v2 ledger, and GUI-G2 GRPO reward suite for Open-Weight Computer Use AI.**

- Interactive web workbench: [seruken.io/computer-use](https://seruken.io/computer-use)
- Zero external runtime dependencies: Pure-ESM JavaScript (`js/src/` — zero `node:*` imports for 100% browser/Node parity) + Pure-stdlib Python 3.10+ (`python/deskseam/`)
- Normative Draft 2020-12 JSON Schemas (`spec/`) and shared golden cross-language vectors (`spec/vectors/parity-vectors.json`)

---

## Architecture Overview

DeskSeam separates untrusted pixel perception from privileged host actuation across three isolation planes:

1. **Plane 1 — Visual Inference Engine (`vLLM` / `SGLang` / `Ollama`):** Air-gapped GPU runtime paired with `grammar.js` / `deskseam.grammar` constrained-decoding GBNF (dynamically dropping `bash` from the grammar whenever Gate-2 integrity drops below `I2_TRUSTED_APP`) and Epoch-Aligned RadixAttention KV scheduling (`context.js`).
2. **Plane 2 — Deterministic Host Control Plane (`deskseam`):**
   - **Coordinate Geometry & Topology:** IEEE-754 half-to-even `smart_resize` (`1280×720 f=32 -> 1280×704`), signed multi-monitor topology (`x < 0`, `y < 0` secondary monitors), InternVL dynamic tiling, AnyRes letterbox unpadding, 2-Pass Coarse-to-Fine 512px RoI Zoom, and 5-point OLS affine fiducial calibration.
   - **5-Gate Action Firewall & Formal 2D IFC Lattice:**
     - **Gate 1:** 5-Stage Unicode Smuggling Pipeline (exempting valid UTS #51 RGI Emoji Flag sequences like `🏴󠁧󠁢󠁳󠁣󠁴󠁿` while catching `U+E0000` tag blocks, Variation Selector runs, unbalanced BiDi isolates, and zero-width obfuscation) + NFKC VPI regex scan.
     - **Gate 2:** Formal `(Confidentiality ∈ C0..C3, Integrity ∈ I0..I3)` 2D IFC lattice with monotonic `join(max C, min I)`, terminal pivot block below `I2_TRUSTED_APP`, and audited declassification tokens.
     - **Gate 3:** `±jitterMarginPx` (`±12px`) sensitive bounding-box safety halo with explicit Hard Benign user-authorized control pass-through.
     - **Gate 4:** Pre-actuation TOCTOU 64×64 patch-hash verification + `UiSettleDetector` (2-period blinking-caret suppressor).
     - **Gate 5:** Dual-Channel Secret-Blind Credential Broker (RFC-6454 exact canonical origin matching, `password_text` role guard, anti-unmask halo protection, exact vault scrubbing) and strict signed monitor-topology bounds.
   - **Crypto Ledger (`.cuatrace` v2):** RFC-8785 float-normalized SHA-256 hash chains + Merkle tree root + binary container (`CUAT\x00\x02` + zlib CAS blobs) + causal step divergence diff (`diff_traces`).
3. **Plane 3 — Kernel-Isolated Desktop Guest (`sandbox/`):**
   - Linux **Landlock LSM** (`ABI v1–v5`, syscalls `444/445/446`) via pure-stdlib `ctypes`
   - Linux **seccomp-bpf** blocking `io_uring_setup`, `ptrace`, `userfaultfd`, `kexec_load`, `mount`, `bpf`, and `ioctl(..., TIOCSTI)`
   - **DNS-Pinning Anti-Rebinding Egress Proxy** rejecting IPv4/IPv6 IMDS (`169.254.0.0/16`, `fd00:ec2::254`, `fe80::/10`), loopback, CGNAT (`100.64.0.0/10`), and RFC1918
   - Host-safe additive `nftables` (`table inet deskseam_egress` scoped to `ds-*` — never calls `flush ruleset`) & hardened `Dockerfile.desktop` (per-session `xauth`, no `-ac`).

---

## Quickstart

### JavaScript / Node 22 CLI
```bash
node js/bin/deskseam.js secbench --format json
node js/bin/deskseam.js coords --width 1280 --height 720 --factor 32
node js/bin/deskseam.js grammar --dialect qwen3-norm-1000 --tainted
node js/bin/deskseam.js sandbox --model ui-mate-27b --runtime firecracker --out ./out-bundle
```

### Python 3.10+ Package & RL Training Hook
```bash
PYTHONPATH=python python3 -m deskseam secbench --format json
PYTHONPATH=python python3 -m deskseam coords --width 1280 --height 720 --factor 32
PYTHONPATH=python python3 -m deskseam sandbox-probe
```

### Run Verification Suites
```bash
node --test js/test/*.test.js
PYTHONPATH=python python3 -m unittest discover -s python/tests -v
```
