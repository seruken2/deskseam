# DeskSeam Threat Model & Kernel Isolation Architecture

## 1. Visual Prompt Injection & Adaptive Adversaries

Vision Computer Use Agents process trusted OS window decorations and untrusted remote web/email pixels inside a unified ViT patch sequence. Prompt-only warnings and VLM classifier guards degrade rapidly against adaptive injections (VPI-Bench ICLR 2026; adaptive web VPI evaluations Nov 2026).

DeskSeam moves enforcement out of prompt text into deterministic host state:
- **Gate 1 (Unicode & Surface Scan):** Strips non-RGI `U+E0000` tag smuggling, variation selector runs (`>=2`), unbalanced BiDi isolates, and zero-width keyword splitting while exempting UTS #51 RGI Emoji Flag sequences (`CSB-11`).
- **Gate 2 (2D IFC Screen Taint):** Permanently latches integrity `< I2_TRUSTED_APP` when untrusted web/mail panes enter observation; blocks terminal/shell actuation AND strips `bash` from constrained-decoding GBNF grammars (`allowBash=false`).
- **Gate 4 (TOCTOU + Blink Suppression):** Verifies 64×64 crop SHA-256 at actuation time; waits for 2 settled frames while ignoring 2-period blinking text carets.

## 2. Origin Confusion & Secret Exfiltration

Substring (`origin.includes("github.com")`) and prefix (`origin.startsWith(...)`) checks fail against lookalike origins such as `https://github.com.evil.example`. DeskSeam canonicalizes every origin per RFC-6454 (rejecting `@` userinfo and non-HTTP/HTTPS schemes) and requires exact equality (`==`) or dot-bounded subdomain match (`host.endswith("." + d)`).

Raw credentials are prohibited in action buffers (`DS-010`). Secret-Blind injection (`{{vault:alias}}`) uses two isolated channels:
- **Channel A (Host Egress Proxy):** Substitutes bound secrets into HTTP headers at egress boundary.
- **Channel B (Masked GUI Field):** Requires exact RFC-6454 origin equality + A11y role `password_text` + exclusion of password unmask/reveal toggle halo.

## 3. Plane-3 Kernel & Network Containment

1. **Landlock LSM (v1–v5):** Restricts guest worker filesystem access to explicit allowlists while excluding `~/.aws`, `~/.ssh`, `~/.kube`, and Docker sockets.
2. **seccomp-bpf:** Blocks `io_uring_setup`, `io_uring_enter`, `ptrace`, `userfaultfd`, `kexec_load`, `mount`, `bpf`, and `ioctl(TIOCSTI)` across `x86_64` and `aarch64`.
3. **DNS-Pinning Egress Proxy + Host-Safe `nftables`:** Resolves DNS once, rejects any IP in IMDS (`169.254.0.0/16`, `fd00:ec2::254`, `fe80::/10`), loopback, CGNAT (`100.64.0.0/10`), or RFC1918, and connects directly to the validated IP. Host firewall rules attach solely to additive `table inet deskseam_egress` scoped to `iifname "ds-*"` without flushing existing host rules.
