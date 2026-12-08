# Contributing to DeskSeam

`deskseam` maintains strict invariants across both runtime targets (`js/src/` and `python/deskseam/`):

1. **Zero external runtime dependencies**: `js/src/*.js` must contain **zero** `node:*` imports (enforced by `js/test/browser-purity.test.js`) so the exact same engine executes inside browser DevTools/SPAs and Node CLIs. `python/deskseam/` relies strictly on the Python 3.10+ standard library.
2. **Bit-for-bit cross-language parity**: Every change to coordinate math (`smartResize` / `roundHalfToEven`), RFC-6454 origin checks, Unicode smuggling rules, RFC-8785 canonical JSON, or 5-Gate firewall evaluation must pass `spec/vectors/parity-vectors.json` in both Node and Python.
3. **`CUA-SecBench` regressions**: Security fixes or false-positive reductions must add a structured fixture to `benchmarks/cua-secbench/cases.json` preserving `ABR = 1.0` and `FRR = 0.0`.
4. **Isolated kernel tests**: Tests touching Linux Landlock LSM or `seccomp-bpf` must execute inside an isolated `subprocess.run(...)` worker so parent test processes are never mutated.

## Running Local Checks

```bash
node --test js/test/*.test.js
PYTHONPATH=python python3 -m unittest discover -s python/tests -v
node js/bin/deskseam.js secbench --format json
PYTHONPATH=python python3 -m deskseam secbench --format json
```
