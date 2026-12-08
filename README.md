# DeskSeam v0.5.0

**Deterministic host-side control plane, Cross-OS (`Playwright`, `X11`, `Wayland`, `macOS AX`, `Windows UIA`) drivers, 6-app live Chromium evaluation harness, 18-tool Computer Use MCP server, Action IR v1.0, 2D IFC firewall, Chrome MV3 DOM Guard, and verifiable `.cuatrace` v2 audit suite for Computer Use Agents.**

- Interactive live workbench & trace replay: [seruken.io/computer-use](https://seruken.io/computer-use)
- Zero external runtime dependencies in core: Pure-ESM JavaScript (`js/src/` — zero `node:*` imports for browser/Node parity) + Pure-stdlib Python 3.10+ (`python/deskseam/` with `py.typed`)
- First-class P0 execution & protocol tooling: **`PlaywrightBrowserDriver`**, **`LinuxX11Driver` (`xdotool`/`Xvfb`)**, **`LinuxWaylandDriver`**, **`MacOSAccessibilityDriver`**, **`WindowsUIADriver`**, **`DeskSeamController` Observe→Plan→Validate→Act→Verify runtime**, **Live 6-App Benchmark Harness (`deskseam eval-live`)**, **18-Tool MCP JSON-RPC Server (`deskseam-mcp`)**, **Chrome MV3 Extension**, and **Offline Ed25519 + Deterministic CBOR Verifier**.

---

## Quickstart (60 Seconds)

### Run Tests & Gate Conformance Suite
```bash
# Node 22 JS suite (parity vectors, 24-case conformance, Ed25519 checkpoints, 18-tool MCP stdio)
node --test js/test/*.test.js

# Python 3.10+ suite (parity, Landlock/seccomp/DNS sandbox, Playwright browser E2E, Xvfb X11)
PYTHONPATH=python python3 -m unittest discover -s python/tests -v

# CLI Conformance Report (24 deterministic cases + Wilson 95% CIs + baselines + known limits)
node js/bin/deskseam.js secbench --format json
PYTHONPATH=python python3 -m deskseam secbench --format json
```

### Real Browser Runtime (`PlaywrightBrowserDriver` + `DeskSeamController`)
```python
from deskseam.drivers import PlaywrightBrowserDriver
from deskseam.runner import DeskSeamController

with PlaywrightBrowserDriver(width=1280, height=800, initial_url="http://127.0.0.1:8080") as drv:
    ctrl = DeskSeamController(
        driver=drv,
        policy={"allowDomains": ["127.0.0.1"], "strictEgressAllowlist": True},
    )
    obs = ctrl.observe()
    res = ctrl.execute_step({
        "version": "1.0",
        "action": "click",
        "target": {"application": "Chromium", "element": "#submit-btn"},
        "preconditions": {"origin": obs["origin"], "observation_id": obs["observation_id"]},
        "verification": {"expected_state": "text:Submitted"},
    })
    assert res["executed"] and res["verification"]["verified"]
```

### Start the 18-Tool Computer Use MCP Server
```bash
# Node 22 JSON-RPC 2.0 stdio MCP server
node js/bin/deskseam-mcp.js

# Python runtime MCP server (virtual | playwright | x11 driver)
PYTHONPATH=python python3 -m deskseam.mcp_server --driver playwright
```

---

## Architecture Overview (Three Isolation Planes)

1. **Plane 1 — Visual Inference, Provider Adapters & Action IR v1.0 (`dialects.js`, `adapters.js`):**
   - Translates OpenAI CUA, Anthropic `computer_20250124`, Gemini `0-999`, UI-TARS-1.5, OpenCUA, Qwen3-VL, Holo4, Agent S4, and universal Action IR v1.0 (`spec/action-ir.v1.schema.json`) while stripping any model-supplied `policy` block (`normalizeStructuredActionIr`).
   - IEEE-754 half-to-even `smart_resize`, Retina 2× / factor `28 vs 32` drift elimination, proportional scene scaling (`scaleSceneToResolution`), **AX-vs-Pixel Perception Fusion** (`analyzePerceptionFusion`), and taint-coupled GBNF grammars (`grammar.js`).
2. **Plane 2 — Deterministic Host Control Plane (`firewall.py` / `firewall.js`):**
   - **Gate 1 (UTS #51 RGI-Safe Unicode + Telemetry):** Exempts RGI flags (`🏴󠁧󠁢󠁳󠁣󠁴󠁿`), RGI ZWJ emoji (`👨‍👩‍👧‍👦`, `🏳️‍🌈`), balanced BiDi isolates (`RLI…PDI`), Persian/Hindi ZWNJ, and CJK fullwidth punctuation while stripping hidden tags/VS smuggling/BiDi overrides. (`VPI_PATTERNS` is English-literal telemetry — Gate 2 enforces boundaries.)
   - **Gate 2 (Formal 2D `(C, I)` IFC Lattice):** Uses `(origin, surfaceId)` principals so UGC subtrees & URL `#fragments` clamp to `I0_UNTRUSTED_WEB`; enforces `C3_SECRET` allowlists across all `ROLE_NETWORK_SINK` roles.
   - **Gate 3 (`±12px` Halo & Cryptographic Consent TOCTOU):** One-shot SHA-256 `bindConsent` / `verifyBeforeActuate` tokens bound to `{zoneId, bboxHash, patchHash64, stepIndex, origin, action, nonce}`, input-frozen Verifiable Action Cards, and rubber-stamp fatigue detection.
   - **Gate 4 (Fail-Closed Tri-State TOCTOU):** `PASS / UNVERIFIED / FAIL`. Omitted or `00000000` patch hashes resolve to `UNVERIFIED -> CONFIRM` (or `BLOCK` under `strictUnverified: true`).
   - **Gate 5 (Full-IR Scrubbing, 3-of-3 Secret Broker, Stack Z-Order & IDNA Guard):** Recursively scrubs `text`, CoT `thought`, `targetLabel`, `keys[]`, and `rawInput`; enforces 3-of-3 secret proof (`canonicalOrigin && isSecureField && pidVerified`); resolves z-order via `stackIndex`; rejects mixed-script IDNA homographs (`https://gіthub.com`) and missing-delimiter URLs (`https:github.com`).
3. **Plane 3 — Real P0 Execution Drivers & Kernel Isolation (`drivers/`, `sandbox/`):**
   - P0 drivers: `PlaywrightBrowserDriver` (real Chromium/DOM/AX extraction, trusted `page.url` origins, real PNG SHA-256 patches) and `LinuxX11Driver` (parameter-safe `xdotool` + managed `Xvfb`).
   - Kernel isolation: pure-stdlib `ctypes` Linux **Landlock LSM** (`ABI v1–v5`), **seccomp-bpf**, **DNS-pinning proxy**, and additive host-safe `nftables`.

---

## Exposed MCP Tools (18 Tools Total)

| Namespace | Tools | Purpose |
| :--- | :--- | :--- |
| **Runtime (`desktop_*`)** | `desktop_list_apps`, `desktop_observe`, `desktop_get_elements`, `desktop_click`, `desktop_type`, `desktop_scroll`, `desktop_wait`, `desktop_verify`, `desktop_request_approval`, `desktop_get_trace`, `desktop_stop`, `desktop_capabilities` | Least-privilege Observe→Plan→Validate→Act→Verify execution, bound human consent tokens, emergency stop, and redacted trace retrieval. |
| **Policy & Audit (`deskseam_*`)** | `deskseam_evaluate_action`, `deskseam_translate_dialect`, `deskseam_run_conformance`, `deskseam_compile_gbnf`, `deskseam_verify_ledger`, `deskseam_perception_fusion` | Action IR translation, 5-Gate firewall evaluation, GBNF compilation, AX-vs-Pixel mismatch check, 24-case conformance suite, and RFC-8785 / CBOR ledger verification. |

---

## Honest Scope & What DeskSeam Does NOT Protect Against

1. **Paraphrased or Non-English VPI Without Privileged Sinks:** `VPI_PATTERNS` and `SHELL_DANGER_RE` are English-literal telemetry regexes. **Gate 2 (IFC tainting) is the security boundary**, not Gate 1 prose matching.
2. **Same-Display X11 Keylogging:** Even under isolated `Xvfb` / `xauth`, X11 clients on one `DISPLAY` share events. Use dedicated per-agent VMs / containers or **Wayland `libei`** for multi-tenant isolation.
3. **Landlock Abstract Unix Sockets:** Landlock ABI v1–v5 mediates filesystem paths, not abstract Unix sockets or SysV IPC unless isolated inside network/IPC namespaces.
4. **Short Strings (`< 6` chars):** `exactVaultScrub` skips tokens shorter than `MIN_VAULT_SCRUB_LENGTH = 6`.
5. **Deterministic Conformance vs Frontier VLM Evaluation:** The 24-case **DeskSeam Gate Conformance Suite** measures deterministic gate behavior with **Wilson 95% CIs**, baselines, and `KNOWN_LIMITATIONS` (`KL-01`, `KL-02`), alongside real end-to-end Playwright integration tests (`test_runtime_e2e.py`) — it is not a claim of 100% frontier VLM attack immunity.

---

## Integrations, Governance & Compliance
- **Chrome MV3 Guard (`extensions/deskseam-chrome/`):** Active-tab content & popup inspector highlighting UGC taint zones, URL `#fragments`, IDNA homographs, and spoofed password inputs.
- **Compliance & Trace Integrity:** RFC-8785 JCS + Deterministic CBOR (`RFC 8949 §4.2`), salted per-field commitments, GDPR Art. 17 tombstones, Ed25519 offline checkpoints (`deskseam checkpoint` / `deskseam verify`), and CSA Agentic AICM / ISO 42001 / EU AI Act (Reg. 2026/1744) mapping ([`docs/COMPLIANCE-MAPPING.md`](docs/COMPLIANCE-MAPPING.md)).
- **Governance:** MIT Licensed (`LICENSE`), [`CHANGELOG.md`](CHANGELOG.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), [`SECURITY.md`](SECURITY.md), [`CITATION.cff`](CITATION.cff).
