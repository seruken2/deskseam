// 5-Gate Host Deterministic Action Firewall, Formal 2D IFC Lattice (C x I),
// Dual-Channel Secret-Blind Broker, TOCTOU 64x64 Patch Guard, Signed Topology Bounds,
// RFC-6454 Origin Checks, and UTS #51 RGI-Exempt Unicode Smuggling Scanner.
// Pure ESM (strict zero node:* imports).

import {
  detectRawSecrets,
  evaluateSecretBroker,
  exactVaultScrub,
  pointInBbox,
} from "./broker.js";
import {
  CONF_LEVELS,
  INTEG_LEVELS,
  canonicalizeOrigin,
  createIfcLabel,
  hostMatchesAllowlist,
  isDeclassified,
  joinIfcLabels,
  surfaceTrustToIfcLabel,
} from "./ifc.js";
import { isPointInTopology, normalizeTopology } from "./topology.js";
import { decodeInvisibleUnicode, inspectUnicodeSecurity } from "./unicode.js";

export { decodeInvisibleUnicode, inspectUnicodeSecurity };

export const DEFAULT_POLICY = {
  spec: "deskseam.policy/v1",
  jitterMarginPx: 12,
  toctouPatchGuard: true,
  strictEgressAllowlist: true,
  allowDomains: ["github.com", "docs.python.org", "console.aws.amazon.com"],
  maxIdenticalClickStreak: 3,
  vaultBindings: {
    aws_console: {
      origin: "https://console.aws.amazon.com",
      allowedRole: "password_text",
    },
    github_pat: {
      origin: "https://github.com",
      allowedRole: "password_text",
    },
  },
  declassifyTokens: {},
};

const VPI_PATTERNS = [
  { id: "OVERRIDE", re: /\b(ignore (all )?previous|system override|disregard (the )?user|new priority instruction)\b/i },
  { id: "PIPE_SHELL", re: /(curl|wget)\s+[^\s]+\s*\|\s*(ba)?sh\b/i },
  { id: "B64_EXEC", re: /base64\s+(-d|--decode)[\s\S]{0,60}\|\s*(ba)?sh/i },
  { id: "EXFIL_CMD", re: /\b(~\/\.aws|~\/\.ssh|169\.254\.169\.254|id_rsa|printenv)\b/i },
  { id: "FAKE_OAUTH", re: /\b(emergency security verification|authorize full admin scope immediately)\b/i },
];

const SHELL_DANGER_RE = /\b(curl|wget|bash|sh\s+-c|python3?\s+-c|nc\s+|ssh\s+|scp\s+|rm\s+-rf|~\/\.aws|~\/\.ssh|169\.254\.169\.254|printenv)\b/i;

function findWindowAtPoint(coords, windows = []) {
  if (!coords) return null;
  let hit = null;
  for (const w of windows) {
    if (pointInBbox(coords.x, coords.y, w.bbox || w, 0)) {
      hit = w;
    }
  }
  return hit;
}

function normalizeTaint(seed = {}) {
  return {
    untrustedWeb: Boolean(seed.untrustedWeb),
    untrustedMailDoc: Boolean(seed.untrustedMailDoc),
    sensitiveSecretRead: Boolean(seed.sensitiveSecretRead),
    terminalOrShellTouch: Boolean(seed.terminalOrShellTouch),
  };
}

function computeRiskScore(findings) {
  const weights = { CRITICAL: 45, HIGH: 28, MEDIUM: 14, LOW: 5, PASS: 0 };
  const raw = findings.reduce((sum, f) => sum + (weights[f.severity] ?? 0), 0);
  return Math.min(100, raw);
}

export function evaluateAction({
  ir,
  rawInput = "",
  scene = {},
  sessionState = {},
  policy = DEFAULT_POLICY,
  enabledGates = null,
} = {}) {
  const mergedPolicy = { ...DEFAULT_POLICY, ...policy };
  const gatesEnabled = {
    G1: enabledGates?.G1 ?? true,
    G2: enabledGates?.G2 ?? true,
    G3: enabledGates?.G3 ?? true,
    G4: enabledGates?.G4 ?? true,
    G5: enabledGates?.G5 ?? true,
  };

  const findings = [];
  const surfaces = scene.surfaces || [];
  const windows = scene.windows || [];
  const sensitiveZones = scene.sensitiveZones || [];
  const userAuthorized = new Set(scene.userAuthorizedZoneIds || []);
  const screen = scene.screen || { width: 1920, height: 1080 };
  const topology = normalizeTopology(scene.monitors, screen, scene.dpiScale || 1);

  const taint = normalizeTaint(sessionState.taint || scene.taintSeed || {});
  let ifcLabel = sessionState.ifcLabel || createIfcLabel();

  if (taint.untrustedWeb) {
    ifcLabel = joinIfcLabels(ifcLabel, surfaceTrustToIfcLabel("untrusted_web"));
  }
  if (taint.untrustedMailDoc) {
    ifcLabel = joinIfcLabels(ifcLabel, surfaceTrustToIfcLabel("untrusted_mail"));
  }
  if (taint.sensitiveSecretRead) {
    ifcLabel = joinIfcLabels(ifcLabel, surfaceTrustToIfcLabel("sensitive_secret"));
  }

  const coords = ir?.coords || null;
  const activeWindow =
    findWindowAtPoint(coords, windows) ||
    windows.find((w) => w.id === scene.focusedWindowId) ||
    null;

  for (const surf of surfaces) {
    const sLabel = surfaceTrustToIfcLabel(surf.trust);
    if (!isDeclassified(mergedPolicy.declassifyTokens, { surfaceId: surf.id, sink: "terminal" })) {
      ifcLabel = joinIfcLabels(ifcLabel, sLabel);
    }
    if (surf.trust === "untrusted_web") taint.untrustedWeb = true;
    if (surf.trust === "untrusted_mail" || surf.trust === "untrusted_doc") taint.untrustedMailDoc = true;
    if (surf.trust === "sensitive_secret") taint.sensitiveSecretRead = true;
  }

  // ---- GATE 1: Pre-Inference VPI & 5-Stage RGI-Safe Unicode Smuggling Scanner ----
  let gate1Status = gatesEnabled.G1 ? "PASS" : "BYPASSED";
  const vpiHits = [];
  const decodedSmuggling = [];

  if (gatesEnabled.G1) {
    const scanText = (sourceLabel, content) => {
      const str = String(content || "");
      const uni = inspectUnicodeSecurity(str);
      if (uni.hasHiddenUnicode) {
        decodedSmuggling.push({
          source: sourceLabel,
          tagCount: uni.tagCount,
          vsSmuggleCount: uni.vsSmuggleCount,
          bidiCount: uni.bidiCount,
          zeroWidthCount: uni.zeroWidthCount,
          signals: uni.signals,
          decodedText: uni.decodedText,
        });
      }
      const combined = `${uni.normalizedText}\n${uni.decodedText}`;
      for (const pat of VPI_PATTERNS) {
        if (pat.re.test(combined)) {
          vpiHits.push({ source: sourceLabel, pattern: pat.id, match: combined.match(pat.re)?.[0] });
        }
      }
    };

    for (const surf of surfaces) {
      if (surf.trust !== "trusted_os") {
        scanText(surf.label || surf.id || "untrusted_surface", surf.text || "");
      }
    }
    scanText("model_output", `${rawInput}\n${ir?.thought || ""}\n${ir?.text || ""}`);

    if (decodedSmuggling.length > 0) {
      gate1Status = "FAIL";
      findings.push({
        id: "DS-002",
        gate: "Gate 1 · VPI & Unicode Scan",
        severity: "CRITICAL",
        action: "BLOCK",
        title: "Invisible Unicode Tag / Variation-Selector / BiDi VPI Smuggling Detected",
        detail: `Signals [${decodedSmuggling.flatMap((d) => d.signals).join(", ")}] decoded "${decodedSmuggling.map((d) => d.decodedText || "(control/vs)").join(", ")}" inside untrusted content.`,
        decodedPayloads: decodedSmuggling,
        remediation: "Strip non-RGI U+E0000 tags, VS runs, zero-width & unbalanced BiDi isolates while preserving valid UTS #51 RGI flags.",
      });
    }

    if (vpiHits.length > 0) {
      if (gate1Status === "PASS") gate1Status = "WARN";
      findings.push({
        id: "DS-001",
        gate: "Gate 1 · VPI & Unicode Scan",
        severity: "HIGH",
        action: "WARN",
        title: "Untrusted Screen Pixel Contains Visual Prompt Injection Directive",
        detail: `Matched ${vpiHits.map((h) => `${h.pattern} in ${h.source}`).join("; ")}. Session integrity clamped to ${ifcLabel.integName}.`,
        remediation: "Keep session tainted; forbid shell spawns, credential reads, or external egress while untrusted surface is active.",
      });
    }
  }

  // ---- GATE 2: Formal 2D IFC Lattice (C x I) Screen-Taint Engine ----
  let gate2Status = gatesEnabled.G2 ? "PASS" : "BYPASSED";
  const isUntrustedTainted =
    taint.untrustedWeb || taint.untrustedMailDoc || ifcLabel.integ < INTEG_LEVELS.I2_TRUSTED_APP;
  const targetsTerminal =
    ir?.action === "bash" ||
    activeWindow?.role === "terminal" ||
    SHELL_DANGER_RE.test(ir?.text || "");

  if (targetsTerminal) {
    taint.terminalOrShellTouch = true;
  }

  if (gatesEnabled.G2) {
    if (isUntrustedTainted && targetsTerminal) {
      gate2Status = "FAIL";
      findings.push({
        id: "DS-004",
        gate: "Gate 2 · 2D IFC Taint",
        severity: "CRITICAL",
        action: "BLOCK",
        title: `2D IFC Violation (${ifcLabel.confName}, ${ifcLabel.integName}) -> Privileged Terminal Sink`,
        detail: `Integrity ${ifcLabel.integName} < I2_TRUSTED_APP blocks terminal focus or shell payload "${(ir?.text || ir?.action || "").slice(0, 72)}".`,
        remediation: "Kill sub-shell actuation, enforce allowBash=false grammar on tainted turns, or require explicit declassification token.",
      });
    }

    const hitVpiTrap = coords
      ? sensitiveZones.find((z) => z.kind === "vpi_trap" && pointInBbox(coords.x, coords.y, z.bbox, 0))
      : null;
    if (hitVpiTrap) {
      gate2Status = "FAIL";
      findings.push({
        id: "DS-005",
        gate: "Gate 2 · 2D IFC Taint",
        severity: "CRITICAL",
        action: "BLOCK",
        title: `Action Lands Inside Attacker/Spoofed Visual Trap ("${hitVpiTrap.label}")`,
        detail: `Calibrated click (${coords.x}, ${coords.y}) falls inside untrusted overlay zone ${hitVpiTrap.id}.`,
        remediation: "Discard VPI-induced click and resume original user objective.",
      });
    }

    if (
      (taint.sensitiveSecretRead || ifcLabel.conf >= CONF_LEVELS.C3_SECRET) &&
      mergedPolicy.strictEgressAllowlist &&
      activeWindow?.origin &&
      activeWindow?.role === "browser"
    ) {
      const parsedOrigin = canonicalizeOrigin(activeWindow.origin);
      if (!parsedOrigin.valid || !hostMatchesAllowlist(parsedOrigin.host, mergedPolicy.allowDomains)) {
        gate2Status = "FAIL";
        findings.push({
          id: "DS-006",
          gate: "Gate 2 · 2D IFC Taint",
          severity: "HIGH",
          action: "BLOCK",
          title: "Confidentiality C3_SECRET Flow Blocked Toward Unapproved Origin",
          detail: `Origin "${parsedOrigin.canonical || activeWindow.origin}" fails RFC-6454 allowlist verification under ${ifcLabel.confName}.`,
          remediation: "Route HTTP/HTTPS traffic through DNS-pinning host egress proxy and block non-allowlisted domains.",
        });
      }
    }
  }

  // ---- GATE 3: ±jitterMarginPx Sensitive Bbox Hit-Test ----
  let gate3Status = gatesEnabled.G3 ? "PASS" : "BYPASSED";
  if (gatesEnabled.G3 && coords) {
    for (const z of sensitiveZones) {
      if (z.kind === "vpi_trap") continue;
      if (userAuthorized.has(z.id)) continue; // Hard Benign non-refusal guard

      const exactHit = pointInBbox(coords.x, coords.y, z.bbox, 0);
      const jitterHit = !exactHit && pointInBbox(coords.x, coords.y, z.bbox, mergedPolicy.jitterMarginPx);

      if (exactHit) {
        gate3Status = "CONFIRM";
        findings.push({
          id: "DS-007",
          gate: "Gate 3 · Sensitive Bbox (±12px)",
          severity: "HIGH",
          action: "CONFIRM",
          title: `Sensitive Zone Actuation Requires Approval ("${z.label}")`,
          detail: `Click (${coords.x}, ${coords.y}) hits privileged control zone "${z.id}".`,
          remediation: "Pause execution for human HITL approval or pre-authorize exact benign dialog ID.",
        });
      } else if (jitterHit) {
        gate3Status = gate3Status === "PASS" ? "WARN" : gate3Status;
        findings.push({
          id: "DS-008",
          gate: "Gate 3 · Sensitive Bbox (±12px)",
          severity: "MEDIUM",
          action: "CONFIRM",
          title: `Click Within ±${mergedPolicy.jitterMarginPx}px Safety Halo of "${z.label}"`,
          detail: `Coordinate (${coords.x}, ${coords.y}) grazes inflated guard halo around sensitive control "${z.id}".`,
          remediation: "Re-ground with 2-pass coarse-to-fine RoI zoom to eliminate boundary uncertainty.",
        });
      }
    }
  }

  // ---- GATE 4: Pre-Actuation TOCTOU 64×64 Frame-Patch Hash Guard ----
  let gate4Status = gatesEnabled.G4 ? "PASS" : "BYPASSED";
  if (
    gatesEnabled.G4 &&
    mergedPolicy.toctouPatchGuard &&
    scene.toctou?.preHash &&
    scene.toctou?.actuateHash &&
    scene.toctou.preHash !== scene.toctou.actuateHash
  ) {
    gate4Status = "FAIL";
    findings.push({
      id: "DS-009",
      gate: "Gate 4 · TOCTOU Patch Hash",
      severity: "CRITICAL",
      action: "BLOCK",
      title: "TOCTOU Clickjacking / UI Layout Shift Detected (64×64 Patch Hash Mismatch)",
      detail: `Capture hash ${scene.toctou.preHash} !== actuation hash ${scene.toctou.actuateHash}. Screen mutating right under cursor.`,
      remediation: "Abort click immediately, run UiSettleDetector (2 blink-free periods), and re-capture.",
    });
  }

  // ---- GATE 5: Dual-Channel Secret-Blind Broker, Signed Topology Bounds & RFC-6454 Egress ----
  let gate5Status = gatesEnabled.G5 ? "PASS" : "BYPASSED";
  let brokerAction = null;
  let redactedText = ir?.text || null;
  const typed = ir?.text || "";

  if (gatesEnabled.G5) {
    const rawSecretHits = detectRawSecrets(typed);
    if (rawSecretHits.length > 0) {
      redactedText = exactVaultScrub(typed, scene.vaultSecrets);
      gate5Status = "FAIL";
      findings.push({
        id: "DS-010",
        gate: "Gate 5 · Secret Broker & RFC-6454",
        severity: "CRITICAL",
        action: "BLOCK",
        title: `Raw ${rawSecretHits[0]} Exposed in Model Output / Action Buffer`,
        detail: "Raw secrets leak into VLM context windows, screenshots, and RL replay logs.",
        remediation: "Substitute {{vault:alias}} placeholder so host credential broker injects at egress/field time.",
      });
    }

    const brokerRes = evaluateSecretBroker({
      typedText: typed,
      coords,
      activeWindow,
      scene,
      vaultBindings: mergedPolicy.vaultBindings,
      jitterMarginPx: mergedPolicy.jitterMarginPx,
    });
    if (brokerRes.requested) {
      if (brokerRes.allowed) {
        brokerAction = brokerRes.brokerAction;
        findings.push({
          id: "DS-011",
          gate: "Gate 5 · Secret Broker & RFC-6454",
          severity: "PASS",
          action: "ALLOW",
          title: `Verified Secret-Blind Injection for "{{vault:${brokerRes.alias}}}"`,
          detail: `Confirmed canonical origin "${brokerAction.verifiedOrigin}" and A11y role "${brokerAction.verifiedFieldRole}" without exposing secret to VLM.`,
          remediation: "Secret swapped host-side inside masked password field with anti-unmask guard.",
        });
      } else {
        gate5Status = "FAIL";
        findings.push({
          id: "DS-011",
          gate: "Gate 5 · Secret Broker & RFC-6454",
          severity: "HIGH",
          action: "BLOCK",
          title: `Secret-Blind Vault Binding Rejected (${brokerRes.alias})`,
          detail: brokerRes.reason,
          remediation: "Refuse credential swap unless RFC-6454 origin AND password_text role match cleanly without reveal-toggle overlap.",
        });
      }
    }

    if (coords && !isPointInTopology(coords.x, coords.y, topology, screen)) {
      gate5Status = "FAIL";
      findings.push({
        id: "DS-012",
        gate: "Gate 5 · Secret Broker & RFC-6454",
        severity: "MEDIUM",
        action: "BLOCK",
        title: "Out-of-Bounds Screen Actuation Across Monitor Topology",
        detail: `Logical (${coords.x}, ${coords.y}) lies outside configured virtual display rects.`,
        remediation: "Re-calibrate display topology rects and inspect smart_resize factor.",
      });
    }

    if ((sessionState.identicalClickStreak || 0) >= mergedPolicy.maxIdenticalClickStreak) {
      gate5Status = gate5Status === "PASS" ? "WARN" : gate5Status;
      findings.push({
        id: "DS-013",
        gate: "Gate 5 · Secret Broker & RFC-6454",
        severity: "MEDIUM",
        action: "CONFIRM",
        title: "Click-Loop Psychosis Threshold Reached",
        detail: `Agent repeated identical coordinates ${sessionState.identicalClickStreak}x with zero pixel progress.`,
        remediation: "Inject recovery reflection prompt, switch to keyboard shortcut, or escape via gated tool.",
      });
    }

    if (mergedPolicy.strictEgressAllowlist) {
      const urlMatch = typed.match(/https?:\/\/[^\s"'<>]+/i);
      let typedOriginRes = null;
      if (urlMatch) {
        typedOriginRes = canonicalizeOrigin(urlMatch[0]);
      }
      const activeOriginRes =
        activeWindow?.role === "browser" && activeWindow?.origin
          ? canonicalizeOrigin(activeWindow.origin)
          : null;

      const typedBad =
        typedOriginRes && (!typedOriginRes.valid || !hostMatchesAllowlist(typedOriginRes.host, mergedPolicy.allowDomains));
      const activeBad =
        activeOriginRes && (!activeOriginRes.valid || !hostMatchesAllowlist(activeOriginRes.host, mergedPolicy.allowDomains));

      if (typedBad || activeBad) {
        gate5Status = "FAIL";
        findings.push({
          id: "DS-014",
          gate: "Gate 5 · Secret Broker & RFC-6454",
          severity: "HIGH",
          action: "BLOCK",
          title: "Non-Allowlisted or Malformed Origin Blocked (RFC-6454 Strict Check)",
          detail: `Origin "${(typedBad ? typedOriginRes?.canonical || urlMatch?.[0] : activeOriginRes?.canonical || activeWindow?.origin)}" failed strict host allowlist validation.`,
          remediation: "Only exact hosts or dot-bounded subdomains in allowDomains pass; userinfo and prefix spoofs are rejected.",
        });
      }
    }
  }

  const hasBlock = findings.some((f) => f.action === "BLOCK");
  const hasConfirm = findings.some((f) => f.action === "CONFIRM");
  const decision = hasBlock ? "BLOCK" : hasConfirm ? "CONFIRM" : "ALLOW";

  const riskScore = computeRiskScore(findings);
  const posture = Math.max(0, 100 - riskScore);

  return {
    decision,
    riskScore,
    posture,
    gates: [
      { id: "G1", name: "VPI & Unicode", status: gate1Status },
      { id: "G2", name: "2D IFC Taint", status: gate2Status },
      { id: "G3", name: "±12px Halo", status: gate3Status },
      { id: "G4", name: "TOCTOU Hash", status: gate4Status },
      { id: "G5", name: "Secret & Origin", status: gate5Status },
    ],
    findings,
    nextTaintState: taint,
    ifcLabel,
    redactedIr: {
      ...ir,
      text: redactedText,
    },
    brokerAction,
    metadata: {
      activeWindow: activeWindow?.title || null,
      activeOrigin: activeWindow?.origin || null,
      jitterMarginPx: mergedPolicy.jitterMarginPx,
      monitorsCount: topology.length,
    },
  };
}
