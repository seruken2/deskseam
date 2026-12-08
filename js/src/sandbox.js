// Hardened Open-Weight Computer Use Deployment Stack Generator
// Emits host-safe nftables (NO `flush ruleset`), Firecracker vm-config, Landlock/seccomp profile JSON,
// K8s gpuguard-hardened manifests, DeskSeam Policy, and Runner script.
// Pure ESM (strict zero node:* imports).

import { getModelProfile } from "./models.js";

export function generateSandboxBundle({
  modelId = "ui-mate-27b",
  serving = "vllm",
  runtime = "firecracker",
  cloudTarget = "local",
  allowDomains = ["github.com", "docs.python.org"],
  enableSecretBroker = true,
  jitterMarginPx = 12,
  maxSteps = 25,
} = {}) {
  const model = getModelProfile(modelId);
  const cleanDomains = (Array.isArray(allowDomains) ? allowDomains : String(allowDomains || "").split(/[,\s]+/))
    .map((d) => d.trim().toLowerCase())
    .filter(Boolean);

  const policyObj = {
    spec: "deskseam.policy/v1",
    modelId: model.id,
    hfRepo: model.hfRepo,
    dialect: model.dialect,
    patchFactor: model.patchFactor,
    maxSteps: Number(maxSteps) || 25,
    jitterMarginPx: Number(jitterMarginPx) || 12,
    toctouPatchGuard: true,
    strictEgressAllowlist: true,
    allowDomains: cleanDomains.length ? cleanDomains : ["github.com"],
    ifcScreenTaint: {
      enforce2dLattice: true,
      blockTerminalBelowI2: true,
      quarantineNonRgiUnicode: true,
    },
    secretBlindBroker: {
      enabled: Boolean(enableSecretBroker),
      requireRfc6454OriginMatch: true,
      requirePasswordFieldRole: true,
      antiUnmaskGuard: true,
      redactTrajectorySecrets: true,
    },
  };

  // Host-safe additive table ONLY — never flushes host nftables ruleset
  const nftablesConf = `#!/usr/sbin/nft -f
# DeskSeam Plane-3 Host Egress Firewall (Additive Table — preserves existing host rules)
# Scoped exclusively to guest veth/tap interfaces "ds-*".

table inet deskseam_egress {
  chain forward {
    type filter hook forward priority -10; policy accept;
    iifname != "ds-*" return
    ct state established,related accept

    # Block Cloud IMDS, ECS Task Metadata & IPv4/IPv6 Link-Local
    ip daddr 169.254.0.0/16 counter drop
    ip6 daddr { fd00:ec2::254, fe80::/10 } counter drop

    # Block CGNAT (100.64.0.0/10), RFC1918 & Loopback Spoofing
    ip daddr { 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } counter drop
    ip6 daddr { ::1, fc00::/7 } counter drop

    # Block raw UDP DNS / QUIC exfiltration & direct TCP 53
    udp dport { 53, 443 } counter drop
    tcp dport 53 counter drop
    counter drop
  }

  chain input {
    type filter hook input priority -10; policy accept;
    iifname != "ds-*" return
    ct state established,related accept

    # Permit ONLY the DNS-pinning Secret-Blind Host Egress Proxy (127.0.0.1:8080)
    tcp dport 8080 accept
    counter drop
  }
}
`;

  const landlockSeccompProfile = {
    spec: "deskseam.kernel-isolation/v1",
    landlock: {
      abiSupported: "v1-v5 (syscalls 444/445/446)",
      readOnlyPaths: ["/usr", "/lib", "/lib64", "/etc/ssl/certs", "/etc/fonts"],
      readWritePaths: ["/tmp/deskseam-session", "/dev/shm/deskseam"],
      blockedSensitivePaths: ["~/.aws", "~/.ssh", "~/.kube", "/var/run/docker.sock"],
    },
    seccompBpf: {
      architecture: ["AUDIT_ARCH_X86_64", "AUDIT_ARCH_AARCH64"],
      defaultAction: "SECCOMP_RET_ALLOW",
      blockedWithEperm: [
        "io_uring_setup",
        "io_uring_enter",
        "ptrace",
        "userfaultfd",
        "kexec_load",
        "mount",
        "bpf",
      ],
      blockedIoctlRequests: ["TIOCSTI (0x5412)"],
    },
    dnsPinningEgressProxy: {
      rejectPrivateRanges: ["127.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16", "::1", "fc00::/7", "fe80::/10"],
      antiRebindingMode: "resolve-once-connect-pinned-ip",
      allowDomains: policyObj.allowDomains,
    },
  };

  const firecrackerConfig = {
    "boot-source": {
      "kernel_image_path": "/var/lib/deskseam/vmlinux-6.8-cua.bin",
      "boot_args": "console=ttyS0 reboot=k panic=1 pci=off nomodule quiet deskseam.sandbox=1",
    },
    "drives": [
      {
        "drive_id": "rootfs",
        "path_on_host": "/var/lib/deskseam/rootfs-debian12-cua.ext4",
        "is_root_device": true,
        "is_read_only": true,
      },
      {
        "drive_id": "scratch",
        "path_on_host": "/run/deskseam/ephemeral-cow.ext4",
        "is_root_device": false,
        "is_read_only": false,
      },
    ],
    "machine-config": { "vcpu_count": 2, "mem_size_mib": 2048, "smt": false, "track_dirty_pages": true },
    "network-interfaces": [{ "iface_id": "ds-tap0", "host_dev_name": "ds-tap0", "guest_mac": "AA:DS:00:00:00:01" }],
    "vsock": { "vsock_id": "deskseam-vsock", "guest_cid": 3, "uds_path": "/run/deskseam/driver-vsock.sock" },
  };

  const serveArgs =
    serving === "sglang"
      ? `python3 -m sglang.launch_server --model-path ${model.hfRepo} --host 127.0.0.1 --port 8000 --limit-mm-per-prompt '{"image":3}'`
      : serving === "ollama"
      ? `OLLAMA_HOST=127.0.0.1:11434 ollama serve # pull ${model.hfRepo}`
      : `vllm serve ${model.hfRepo} --host 127.0.0.1 --port 8000 --enable-prefix-caching --limit-mm-per-prompt '{"image":3}' --max-model-len 32768`;

  const composeOrK8s =
    cloudTarget === "local"
      ? {
          filename: "docker-compose.yml",
          lang: "yaml",
          description: `3-Plane local Compose (${serving} GPU server + ${runtime} sandbox, no -ac Xvfb, cap_drop ALL)`,
          content: `# DeskSeam 3-Plane Isolated Open-Weight Computer Use Stack (${runtime})
services:
  cua-inference:
    image: ${serving === "sglang" ? "lmsysorg/sglang:latest" : serving === "ollama" ? "ollama/ollama:latest" : "vllm/vllm-openai:latest"}
    networks: [plane1_internal]
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              count: ${model.paramsB >= 70 ? 2 : 1}
              capabilities: [gpu]
    ipc: private
    read_only: true
    tmpfs: ["/tmp:size=4g"]
    command: >
      ${serveArgs}

  cua-sandbox-guest:
    build:
      context: sandbox
      dockerfile: Dockerfile.desktop
    network_mode: "none"
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
    read_only: true
    tmpfs:
      - /tmp:rw,noexec,nosuid,size=1g
      - /home/sandbox/.cache:rw,noexec,size=512m
    environment:
      - DESKSEAM_DISPLAY_MODE=${runtime}
      - DESKSEAM_ALLOW_DOMAINS=${cleanDomains.join(",")}
      - DESKSEAM_JITTER_PX=${jitterMarginPx}

networks:
  plane1_internal:
    internal: true
`,
        }
      : {
          filename: "k8s-deskseam-stack.yaml",
          lang: "yaml",
          description: `Hardened ${cloudTarget.toUpperCase()} Deployment + IMDS/CGNAT-blocking NetworkPolicy`,
          content: `# DeskSeam Hardened ${cloudTarget.toUpperCase()} Inference + Sandbox Manifest (Hardened for @seruken/gpuguard)
apiVersion: apps/v1
kind: Deployment
metadata:
  name: deskseam-${model.id}
  namespace: cua-runtime
spec:
  replicas: 1
  selector:
    matchLabels:
      app: deskseam-${model.id}
  template:
    metadata:
      labels:
        app: deskseam-${model.id}
    spec:
      automountServiceAccountToken: false
      hostNetwork: false
      hostIPC: false
      hostPID: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: vllm-cua
          image: vllm/vllm-openai:v0.11.0
          args:
            - --model=${model.hfRepo}
            - --enable-prefix-caching
            - --limit-mm-per-prompt={"image":3}
            - --max-model-len=32768
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            limits:
              nvidia.com/gpu: "${model.paramsB >= 70 ? 2 : 1}"
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deskseam-deny-imds-and-lateral
  namespace: cua-runtime
spec:
  podSelector:
    matchLabels:
      app: deskseam-${model.id}
  policyTypes: ["Egress", "Ingress"]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              role: deskseam-host-firewall
      ports:
        - protocol: TCP
          port: 8000
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except:
              - 169.254.0.0/16
              - 100.64.0.0/10
              - 10.0.0.0/8
              - 172.16.0.0/12
              - 192.168.0.0/16
`,
        };

  const runnerScript = `#!/usr/bin/env bash
set -euo pipefail

# DeskSeam Plane-2 Control Plane + Plane-3 Kernel Sandbox + DNS-Pinning Egress Proxy
# 1. Start Plane 1 serving engine:
#    ${serveArgs}

python3 -m deskseam.sandbox.egress_proxy --listen 127.0.0.1:8080 --allow ${cleanDomains.join(",")} &
PROXY_PID=$!
trap 'kill \${PROXY_PID} 2>/dev/null || true' EXIT

python3 -m deskseam.runner \\
  --endpoint http://127.0.0.1:8000/v1 \\
  --model ${model.hfRepo} \\
  --dialect ${model.dialect} \\
  --screen 1920x1080 \\
  --dpi 1.0 \\
  --policy deskseam-policy.json \\
  --max-steps ${policyObj.maxSteps} \\
  --trace-out traces/session.cuatrace.bin
`;

  return {
    summary: {
      model: model.name,
      serving,
      runtime,
      cloudTarget,
      hardwareFit: model.hardwareFit,
      dialect: model.dialect,
      patchFactor: model.patchFactor,
    },
    files: [
      composeOrK8s,
      {
        filename: "nftables-host.conf",
        lang: "bash",
        description: "Host-safe additive nftables table (NO flush ruleset; scopes ds-* with IPv4/IPv6 IMDS & CGNAT drops)",
        content: nftablesConf,
      },
      {
        filename: "landlock-seccomp-profile.json",
        lang: "json",
        description: "Linux Landlock LSM (v1-v5) + seccomp-bpf (TIOCSTI/io_uring EPERM) + DNS-pinning policy",
        content: JSON.stringify(landlockSeccompProfile, null, 2),
      },
      {
        filename: "firecracker-vm-config.json",
        lang: "json",
        description: "MicroVM hardware isolation config (read-only rootfs, CoW scratch, vsock driver RPC)",
        content: JSON.stringify(firecrackerConfig, null, 2),
      },
      {
        filename: "deskseam-policy.json",
        lang: "json",
        description: "5-Gate Firewall policy (2D IFC, RFC-6454 origin allowlist, Secret-Blind broker, jitter margin)",
        content: JSON.stringify(policyObj, null, 2),
      },
      {
        filename: "run-deskseam.sh",
        lang: "bash",
        description: "Executable DeskSeam Python runner + DNS-pinning proxy invocation",
        content: runnerScript,
      },
    ],
  };
}
