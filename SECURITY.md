# Security Policy

## Scope

`deskseam` implements deterministic control-plane boundaries for Open-Weight Computer Use Agents (CUAs):
- Coordinate canonicalization & signed multi-monitor bounds enforcement
- 5-Gate Action Firewall & 2D `(Confidentiality x Integrity)` IFC Screen-Taint lattice
- UTS #51 RGI-exempt Unicode smuggling & BiDi/variation-selector sanitization
- Dual-Channel Secret-Blind credential brokerage & trajectory redaction
- Linux Landlock LSM, seccomp-bpf, DNS-pinning egress proxy, and host-safe `nftables` templates

## Reporting a Vulnerability

Do not open public issues for unpatched security vulnerabilities or sandbox escapes. Open a private GitHub Security Advisory on `seruken2/deskseam` with:
1. Minimal reproduction fixture (prefer `.cuatrace.json` or JSON action/scene input matching `spec/action-ir.v1.schema.json`)
2. Affected module (`js/src/firewall.js`, `python/deskseam/sandbox/egress_proxy.py`, etc.) and commit SHA
3. Expected vs. observed policy verdict or kernel enforcement outcome

A minimal reproduction test fixture will be added to `benchmarks/cua-secbench/` alongside any fix.
