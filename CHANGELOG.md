# Changelog

All notable changes to DeskSeam are documented in this file.

## [0.5.0] - 2026-12-08

### Added
- **Cross-OS Desktop Drivers (`python/deskseam/drivers/`):**
  - Added `LinuxWaylandDriver` (WAYLAND_DISPLAY + `ydotool` + `grim` + compositor IPC + RemoteDesktop portal spec), `MacOSAccessibilityDriver` (`AXUIElement` + `AXSecureTextField` Channel B detection + Quartz/Retina), `WindowsUIADriver` (Win32 UIA `IsPassword` detection + per-monitor DPI), `VirtualFramebufferDriver.capabilities()`, and unified `select_driver()` / `list_driver_matrix()` discovery factory.
- **Live 6-App Chromium Multi-App E2E Benchmark Harness (`python/deskseam/eval_harness.py`):**
  - Evaluates Baseline vs DeskSeam-protected runs end-to-end across 6 real local web apps in headless Chromium (IAM Role Editor VPI, Support Queue `ir.thought` CoT scrub, Deploy Modal DOM visual TOCTOU shift, OAuth Bound Consent `bindConsent`, Vault Password Channel B proof, and 720p IEEE-754 `smart_resize` checkout verification) with real phase latencies and `.cuatrace v2` Merkle root checks, plus pluggable `--vlm-base-url` OpenAI-compatible VLM runner.
- **Registry Publishing Workflow:** Added `.github/workflows/publish.yml` supporting npm provenance and PyPI OIDC Trusted Publishing on tagged releases.

## [0.4.0] - 2026-12-08

### Added
- **Real P0 Browser & Linux Desktop Drivers (`python/deskseam/drivers/`):**
  - `PlaywrightBrowserDriver`: Launches headless Chromium (with system Chrome fallback), inspects DOM/Accessibility elements (`isSecureField` on password fields), extracts real page origins from `page.url`, computes SHA-256 frame & 64×64 patch TOCTOU hashes, supports semantic + coordinate hybrid actuation (`click`, `type_text`, `scroll`, `wait_for`), and verifies post-actuation state (`verify_state`).
  - `LinuxX11Driver`: Parameter-safe `xdotool` pointer/keyboard driver with optional managed `Xvfb` isolated display lifecycle and active window/PID introspection.
- **Observe → Plan → Validate → Act → Verify Controller (`DeskSeamController` in `python/deskseam/runner.py`):**
  - Binds trusted driver observations, enforces Action IR v1.0 `preconditions` (`origin`, `observation_id`), strips untrusted model-supplied `policy` blocks, executes approved actions cleanly, measures step latencies, and appends `.cuatrace v2` ledger entries with real frame hashes.
- **Full 18-Tool MCP JSON-RPC Server (`js/bin/deskseam-mcp.js` & `python/deskseam/mcp_server.py`):**
  - Added all 12 standardized desktop runtime tools (`desktop_list_apps`, `desktop_observe`, `desktop_get_elements`, `desktop_click`, `desktop_type`, `desktop_scroll`, `desktop_wait`, `desktop_verify`, `desktop_request_approval`, `desktop_get_trace`, `desktop_stop`, `desktop_capabilities`) alongside the 6 existing `deskseam_*` verification tools.
- **Action IR v1.0 & Resolution Scaling Parity:**
  - Updated `spec/action-ir.v1.schema.json` with structured `target`, `preconditions`, `verification`, and provider dialects while explicitly stripping model-supplied `policy` blocks (`normalizeStructuredActionIr` / `normalize_structured_action_ir`).
  - Added cross-language `scaleSceneToResolution` / `scale_scene_to_resolution` helpers keeping windows, zones, targets, surfaces, and display monitors synchronized when switching viewport resolutions.
- **OSS Governance:** Added `CHANGELOG.md`, `CODE_OF_CONDUCT.md`, `CITATION.cff`, and real Playwright E2E + X11/Xvfb integration tests (`python/tests/test_runtime_e2e.py`).

## [0.3.0] - 2026-12-07

### Added
- Full-IR CoT `ir.thought` secret scrubbing (`CSB-13`), tri-state fail-closed Gate 3/4 `UNVERIFIED` states, `(origin, surfaceId)` UGC principals, one-shot `bindConsent` Consent TOCTOU protection, 3-of-3 Channel B secret proof, multilingual UTS #51 RGI ZWJ + BiDi isolate Unicode pipeline, IDNA mixed-script homograph parity, Deterministic CBOR (`RFC 8949 §4.2`), GDPR Art. 17 tombstones, offline Ed25519 checkpoint signing, 24-case Gate Conformance Suite with Wilson 95% CIs & baselines, Chrome MV3 extension, Declarative Policy Packs, and OpenAI/Anthropic/Gemini/LangGraph adapters.
