# Contributing to DeskSeam

`deskseam` maintains strict invariants across both runtime targets (`js/src/` and `python/deskseam/`):

1. **Zero external runtime dependencies**: `js/src/*.js` must contain **zero** `node:*` imports (enforced by `js/test/browser-purity.test.js`) so the exact same engine executes inside browser DevTools/SPAs and Node CLIs. OS/crypto CLI helpers (`node:crypto`, stdio MCP) belong strictly in `js/bin/`. `python/deskseam/` relies strictly on the Python 3.10+ standard library.
2. **Bit-for-bit cross-language parity**: Every change to coordinate math (`smartResize` / `roundHalfToEven`), RFC-6454/IDNA origin checks, Unicode smuggling rules, RFC-8785 canonical JSON, Deterministic CBOR (`RFC 8949 §4.2`), or 5-Gate firewall evaluation must pass `spec/vectors/parity-vectors.json` in both Node and Python.
3. **Regression fixtures & honest limitations**: Every security fix PR MUST add a structured fixture to `benchmarks/cua-secbench/cases.json` that **failed before the fix and passes after**. Known architectural limitations MUST remain documented in `KNOWN_LIMITATIONS` (`docs/THREAT-MODEL.md` & conformance output) rather than silently excluded from test denominators.
4. **Isolated kernel tests**: Tests touching Linux Landlock LSM or `seccomp-bpf` must execute inside an isolated `subprocess.run(...)` worker so parent test processes are never mutated.

## Running Local Checks

```bash
node --test js/test/*.test.js
PYTHONPATH=python python3 -m unittest discover -s python/tests -v
node js/bin/deskseam.js secbench --format json
PYTHONPATH=python python3 -m deskseam secbench --format json
```
