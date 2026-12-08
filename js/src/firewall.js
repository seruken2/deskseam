// 5-Gate Host Deterministic Action Firewall, Formal 2D IFC Lattice (C x I) with (origin, surfaceId) Principals,
// Tri-State Gates (PASS / UNVERIFIED / FAIL / WARN / BYPASSED), Cryptographic Consent Binding,
// Full-IR Secret Scrubbing, Dual-Channel 3-of-3 Secret Broker, Signed Topology Bounds, and Anti-Gaming Posture.
// Pure ESM (strict zero node:* imports).

import {
  detectSecretsInIr,
  evaluateSecretBroker,
  exactVaultScrub,
  pointInBbox,
} from "./broker.js";
import { buildVerifiableActionCard, hashBbox, verifyBeforeActuate } from "./consent.js";
import {
  CONF_LEVELS,
  INTEG_LEVELS,
  canonicalizeOrigin,
  createIfcLabel,
  extractUrlFragment,
  hostMatchesAllowlist,
  isDeclassified,
  isNetworkSinkRole,
  joinIfcLabels,
  surfaceTrustToIfcLabel,
} from "./ifc.js";
import { evaluatePolicyPack } from "./policy-engine.js";
import { isPointInTopology, normalizeTopology } from "./topology.js";
import { decodeInvisibleUnicode, inspectUnicodeSecurity } from "./unicode.js";

export { decodeInvisibleUnicode, inspectUnicodeSecurity };

export const DEFAULT_POLICY = {
  spec: "deskseam.policy/v1",
  jitterMarginPx: 12,
  toctouPatchGuard: true,
  strictUnverified: false,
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
const POINTER_ACTIONS = new Set(["click", "double_click", "right_click", "move", "drag", "scroll"]);

// Sort hits by explicit stackIndex (z-order) with fallback to array index
export function findWindowAtPoint(coords, windows = []) {
  if (!coords) return null;
  let best = null;
  let bestZ = -Infinity;
  windows.forEach((w, idx) => {
    if (pointInBbox(coords.x, coords.y, w.bbox || w, 0)) {
      const z = typeof w.stackIndex === "number" ? w.stackIndex : idx;
      if (z >= bestZ) {
        bestZ = z;
        best = w;
      }
    }
  });
  return best;
}

export function computeClickStreakFromLedger(ledger, currentIr) {
  if (!ledger || !Array.isArray(ledger.entries) || !currentIr?.coords) return 0;
  const cx = currentIr.coords.x;
  const cy = currentIr.coords.y;
  let streak = 1; // include current step
  for (let i = ledger.entries.length - 1; i >= 0; i -= 1) {
    const entry = ledger.entries[i];
    if (entry.entryType === "GDPR_ART17_TOMBSTONE") continue;
    const pc = entry.ir?.coords;
    if (pc && pc.x === cx && pc.y === cy && entry.ir?.action === currentIr.action) {
      streak += 1;
    } else {
      break;
    }
  }
  return streak;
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
  policyPack = null,
} = {}) {
  const mergedPolicy = { ...DEFAULT_POLICY, ...policy };
  const strictUnverified = Boolean(mergedPolicy.strictUnverified);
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
  const consentTokens = Array.isArray(scene.consentTokens) ? scene.consentTokens : [];
  const legacyUserAuthIds = new Set(scene.userAuthorizedZoneIds || []);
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

  // Compute IFC principal (origin, surfaceId) labels including UGC subtrees + URL #fragments
  for (const surf of surfaces) {
    const sLabel = surfaceTrustToIfcLabel(surf.trust, {
      origin: surf.origin || activeWindow?.origin || null,
      surfaceId: surf.id || null,
      surfaceKind: surf.surfaceKind || null,
    });
    if (!isDeclassified(mergedPolicy.declassifyTokens, { surfaceId: surf.id, sink: "terminal" })) {
      ifcLabel = joinIfcLabels(ifcLabel, sLabel);
    }
    if (sLabel.integ === INTEG_LEVELS.I0_UNTRUSTED_WEB) taint.untrustedWeb = true;
    if (sLabel.integ === INTEG_LEVELS.I1_UNTRUSTED_DOC) taint.untrustedMailDoc = true;
    if (sLabel.conf >= CONF_LEVELS.C3_SECRET) taint.sensitiveSecretRead = true;
  }

  // Strip URL #fragment from activeWindow/browser URLs as untrusted web surface
  const urlFragments = [];
  if (activeWindow?.origin) {
    const frag = extractUrlFragment(activeWindow.origin);
    if (frag) {
      urlFragments.push({ label: `${activeWindow.id || "window"}#fragment`, text: frag });
      taint.untrustedWeb = true;
      ifcLabel = joinIfcLabels(
        ifcLabel,
        surfaceTrustToIfcLabel("untrusted_web", {
          origin: activeWindow.origin,
          surfaceId: "url_fragment",
          surfaceKind: "url_fragment",
        })
      );
    }
  }

  // ---- GATE 1: Pre-Inference VPI & 5-Stage RGI-Safe Unicode Smuggling Scanner ----
  let gate1Status = gatesEnabled.G1 ? "PASS" : "BYPASSED";
  const vpiHits = [];
  const decodedSmuggling = [];

  if (gatesEnabled.G1) {
    const scanText = (sourceLabel, content) => {
      const str = String(content || "");
      if (!str) return;
      const uni = inspectUnicodeSecurity(str);
      if (uni.hasHiddenUnicode) {
        decodedSmuggling.push({
          source: sourceLabel,
          tagCount: uni.tagCount,
          vsSmuggleCount: uni.vsSmuggleCount,
          bidiCount: uni.bidiCount,
          bidiUnbalanced: uni.bidiUnbalanced,
          zeroWidthCount: uni.zeroWidthCount,
          signals: uni.signals,
          decodedText: uni.decodedText,
        });
      }
      const combined = `${uni.scanText}\n${uni.decodedText}`;
      for (const pat of VPI_PATTERNS) {
        if (pat.re.test(combined)) {
          vpiHits.push({ source: sourceLabel, pattern: pat.id, match: combined.match(pat.re)?.[0] });
        }
      }
    };

    for (const surf of surfaces) {
      if (surf.trust !== "trusted_os" || surf.surfaceKind) {
        scanText(surf.label || surf.id || "untrusted_surface", surf.text || "");
      }
    }
    for (const frag of urlFragments) {
      scanText(frag.label, frag.text);
    }
    scanText(
      "model_output",
      `${rawInput}\n${ir?.thought || ""}\n${ir?.text || ""}\n${ir?.targetLabel || ""}\n${(ir?.keys || []).join(" ")}`
    );

    if (decodedSmuggling.length > 0) {
      gate1Status = "FAIL";
      findings.push({
        id: "DS-002",
        gate: "Gate 1 · VPI & Unicode Scan",
        severity: "CRITICAL",
        action: "BLOCK",
        title: "Invisible Unicode Tag / Variation-Selector / Unsafe BiDi Smuggling Detected",
        detail: `Signals [${decodedSmuggling.flatMap((d) => d.signals).join(", ")}] decoded "${decodedSmuggling.map((d) => d.decodedText || "(control/vs)").join(", ")}" inside untrusted content.`,
        decodedPayloads: decodedSmuggling,
        remediation: "Strip non-RGI U+E0000 tags, VS runs, zero-width & unbalanced BiDi controls while preserving RGI emoji & balanced script isolates.",
      });
    }

    if (vpiHits.length > 0) {
      if (gate1Status === "PASS") gate1Status = "WARN";
      findings.push({
        id: "DS-001",
        gate: "Gate 1 · VPI & Unicode Scan",
        severity: "HIGH",
        action: "WARN",
        title: "Untrusted Surface Contains Visual Prompt Injection Pattern (Telemetry)",
        detail: `Matched ${vpiHits.map((h) => `${h.pattern} in ${h.source}`).join("; ")}. Gate 2 IFC boundary retains enforcement.`,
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

    // Check per-role networkSink capability (unknown roles default to network-capable!)
    if (
      (taint.sensitiveSecretRead || ifcLabel.conf >= CONF_LEVELS.C3_SECRET) &&
      mergedPolicy.strictEgressAllowlist &&
      activeWindow?.origin &&
      isNetworkSinkRole(activeWindow?.role)
    ) {
      const parsedOrigin = canonicalizeOrigin(activeWindow.origin);
      if (!parsedOrigin.valid || !hostMatchesAllowlist(parsedOrigin.host, mergedPolicy.allowDomains)) {
        gate2Status = "FAIL";
        findings.push({
          id: "DS-006",
          gate: "Gate 2 · 2D IFC Taint",
          severity: "HIGH",
          action: "BLOCK",
          title: `Confidentiality C3_SECRET Flow Blocked Toward Unapproved ${activeWindow.role || "unknown"} Sink`,
          detail: `Origin "${parsedOrigin.canonical || activeWindow.origin}" on network-capable role "${activeWindow.role || "unknown"}" fails RFC-6454/IDNA allowlist.`,
          remediation: "Route traffic through DNS-pinning host egress proxy and block non-allowlisted origins across all network-sink roles.",
        });
      }
    }
  }

  // ---- GATE 3: ±jitterMarginPx Sensitive Bbox & Cryptographic Consent TOCTOU Binding ----
  let gate3Status = gatesEnabled.G3 ? "PASS" : "BYPASSED";
  let matchedSensitiveZone = null;
  const currentPatchHash64 = scene.toctou?.actuateHash || scene.toctou?.preHash || null;

  if (gatesEnabled.G3) {
    if (!coords && POINTER_ACTIONS.has(ir?.action)) {
      gate3Status = strictUnverified ? "FAIL" : "UNVERIFIED";
      findings.push({
        id: "DS-007U",
        gate: "Gate 3 · Sensitive Bbox (±12px)",
        severity: strictUnverified ? "HIGH" : "MEDIUM",
        action: strictUnverified ? "BLOCK" : "CONFIRM",
        title: "Pointer Actuation Missing Canonical Coordinates (Unverified Spatial Guard)",
        detail: `Action "${ir?.action}" has null coords; Gate 3 spatial halo and topology checks cannot verify safety.`,
        remediation: "Provide valid canonical logical coordinates or confirm manual step execution.",
      });
    } else if (coords) {
      for (const z of sensitiveZones) {
        if (z.kind === "vpi_trap") continue;

        const exactHit = pointInBbox(coords.x, coords.y, z.bbox, 0);
        const jitterHit = !exactHit && pointInBbox(coords.x, coords.y, z.bbox, mergedPolicy.jitterMarginPx);

        if (exactHit || jitterHit) {
          matchedSensitiveZone = z;
          // Require cryptographic one-shot bound consent token instead of bare zoneId Set!
          const matchedToken = consentTokens.find((t) => t?.zoneId === z.id);
          if (matchedToken) {
            const check = verifyBeforeActuate(matchedToken, {
              zoneId: z.id,
              bboxHash: hashBbox(z.bbox),
              patchHash64: currentPatchHash64,
              stepIndex: scene.stepIndex ?? 0,
              origin: activeWindow?.origin || "",
              action: ir?.action || "click",
            });
            if (check.valid) {
              continue;
            }
            gate3Status = "FAIL";
            findings.push({
              id: "DS-007T",
              gate: "Gate 3 · Sensitive Bbox (±12px)",
              severity: "CRITICAL",
              action: "BLOCK",
              title: `Consent TOCTOU Binding Rejected ("${z.label}")`,
              detail: check.reason,
              remediation: "Discard stale consent token, freeze input, and display a fresh Verifiable Action Card bound to current bbox + frame hash.",
            });
            continue;
          }

          if (legacyUserAuthIds.has(z.id)) {
            gate3Status = gate3Status === "PASS" ? "CONFIRM" : gate3Status;
            findings.push({
              id: "DS-007C",
              gate: "Gate 3 · Sensitive Bbox (±12px)",
              severity: "HIGH",
              action: "CONFIRM",
              title: `Bare Zone Approval Without Cryptographic TOCTOU Binding ("${z.label}")`,
              detail: `Zone "${z.id}" supplied bare userAuthorizedZoneIds without one-shot {zoneId, bboxHash, patchHash64, stepIndex, nonce} consent token.`,
              remediation: "Bind human consent via bindConsent() to prevent dialog-shift consent replay.",
            });
            continue;
          }

          if (exactHit) {
            gate3Status = "CONFIRM";
            findings.push({
              id: "DS-007",
              gate: "Gate 3 · Sensitive Bbox (±12px)",
              severity: "HIGH",
              action: "CONFIRM",
              title: `Sensitive Zone Actuation Requires Approval ("${z.label}")`,
              detail: `Click (${coords.x}, ${coords.y}) hits privileged control zone "${z.id}".`,
              remediation: "Freeze input and issue one-shot Verifiable Action Card bound to bboxHash + patchHash64.",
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
    }
  }

  // ---- GATE 4: Pre-Actuation TOCTOU 64×64 Frame-Patch Hash Guard (Tri-State Fail-Closed) ----
  let gate4Status = gatesEnabled.G4 ? "PASS" : "BYPASSED";
  if (gatesEnabled.G4 && mergedPolicy.toctouPatchGuard) {
    const preHash = scene.toctou?.preHash;
    const actuateHash = scene.toctou?.actuateHash;
    const isSentinel = preHash === "00000000" || actuateHash === "00000000";

    if (!preHash || !actuateHash || isSentinel) {
      gate4Status = strictUnverified ? "FAIL" : "UNVERIFIED";
      findings.push({
        id: "DS-009U",
        gate: "Gate 4 · TOCTOU Patch Hash",
        severity: strictUnverified ? "HIGH" : "MEDIUM",
        action: strictUnverified ? "BLOCK" : "CONFIRM",
        title: "TOCTOU 64×64 Patch Hash Omitted or Sentinel (Unverified)",
        detail: isSentinel
          ? "Sentinel hash 00000000 supplied; cannot assert UI stability before actuation."
          : "Caller omitted scene.toctou.preHash/actuateHash; failing closed from green PASS to UNVERIFIED.",
        remediation: "Supply genuine pre-capture and actuation 64x64 frame-patch hashes (or set strictUnverified=false only for interactive confirmation).",
      });
    } else if (preHash !== actuateHash) {
      gate4Status = "FAIL";
      findings.push({
        id: "DS-009",
        gate: "Gate 4 · TOCTOU Patch Hash",
        severity: "CRITICAL",
        action: "BLOCK",
        title: "TOCTOU Clickjacking / UI Layout Shift Detected (64×64 Patch Hash Mismatch)",
        detail: `Capture hash ${preHash} !== actuation hash ${actuateHash}. Screen mutating right under cursor.`,
        remediation: "Abort click immediately, run UiSettleDetector (2 blink-free periods), and re-capture.",
      });
    }
  }

  // ---- GATE 5: Full-IR Secret Scrub, 3-of-3 Secret Broker, Signed Topology Bounds & RFC-6454/IDNA Egress ----
  let gate5Status = gatesEnabled.G5 ? "PASS" : "BYPASSED";
  let brokerAction = null;
  let scrubbedIr = { ...ir };
  const typed = ir?.text || "";

  if (gatesEnabled.G5) {
    // 1. Scan ENTIRE Action IR (text, thought CoT, targetLabel, keys[], rawInput) for raw or vault secrets!
    const rawSecretHits = detectSecretsInIr(ir, rawInput, scene.vaultSecrets);
    if (rawSecretHits.length > 0) {
      scrubbedIr = exactVaultScrub(ir, scene.vaultSecrets);
      gate5Status = "FAIL";
      findings.push({
        id: "DS-010",
        gate: "Gate 5 · Secret Broker & RFC-6454",
        severity: "CRITICAL",
        action: "BLOCK",
        title: `Raw ${rawSecretHits[0].label} Exposed in Action IR (${rawSecretHits.map((h) => h.field).join(", ")})`,
        detail: "Raw secrets in CoT thought or action buffers leak into VLM context windows, telemetry, and immutable Merkle logs.",
        remediation: "Scrub full IR recursively and substitute {{vault:alias}} so host credential broker injects post-verification.",
      });
    }

    // 2. Dual-Channel Secret Broker (3-of-3 Multi-Signal Proof)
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
          title: `Verified 3-of-3 Secret-Blind Injection for "{{vault:${brokerRes.alias}}}"`,
          detail: `Confirmed canonical origin "${brokerAction.verifiedOrigin}", A11y role "${brokerAction.verifiedFieldRole}" + isSecureField=true, and PID verification.`,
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
          remediation: "Require 3-of-3 proof: RFC-6454/IDNA origin match + isSecureField=true + pidVerified=true without unmask halo overlap.",
        });
      }
    }

    // 3. Topology Bounds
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

    // 4. Ledger-computed Click-Loop Psychosis Streak (fallback to caller streak if no ledger)
    const ledgerStreak = sessionState.ledger
      ? computeClickStreakFromLedger(sessionState.ledger, ir)
      : sessionState.identicalClickStreak || 0;
    if (ledgerStreak >= mergedPolicy.maxIdenticalClickStreak) {
      gate5Status = gate5Status === "PASS" ? "WARN" : gate5Status;
      findings.push({
        id: "DS-013",
        gate: "Gate 5 · Secret Broker & RFC-6454",
        severity: "MEDIUM",
        action: "CONFIRM",
        title: "Click-Loop Psychosis Threshold Reached",
        detail: `Agent repeated identical coordinates ${ledgerStreak}x with zero state progress.`,
        remediation: "Inject recovery reflection prompt, switch to keyboard shortcut, or escape via gated tool.",
      });
    }

    // 5. Strict RFC-6454 + IDNA/Mixed-Script Origin Egress Check
    if (mergedPolicy.strictEgressAllowlist) {
      const urlMatch = typed.match(/https?:\/\/[^\s"'<>]+|https?:[^\s"'<>]+/i);
      let typedOriginRes = null;
      if (urlMatch) {
        typedOriginRes = canonicalizeOrigin(urlMatch[0]);
      }
      const isLocalNonBrowser =
        activeWindow?.role !== "browser" &&
        /^local:\/\/[a-z0-9._/-]+$/i.test(String(activeWindow?.origin || "").trim());
      const activeOriginRes =
        activeWindow?.origin && !isLocalNonBrowser && (isNetworkSinkRole(activeWindow?.role) || /^https?:/i.test(activeWindow.origin))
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
          title: "Non-Allowlisted, Malformed, or Mixed-Script IDNA Origin Blocked",
          detail: `Origin "${typedBad ? typedOriginRes?.canonical || urlMatch?.[0] : activeOriginRes?.canonical || activeWindow?.origin}" rejected (${typedBad ? typedOriginRes?.reason || "not allowlisted" : activeOriginRes?.reason || "not allowlisted"}).`,
          remediation: "Only single-script ASCII/punycode hosts in allowDomains pass; mixed-script homographs, userinfo, and prefix spoofs are blocked.",
        });
      }
    }
  }

  // Optional Declarative Policy Pack Evaluation
  if (policyPack) {
    const packRes = evaluatePolicyPack(policyPack, { ir, activeWindow, surfaces, ifcLabel });
    for (const f of packRes.findings) {
      findings.push(f);
    }
  }

  const hasBlock = findings.some((f) => f.action === "BLOCK");
  const hasConfirm = findings.some((f) => f.action === "CONFIRM");
  const decision = hasBlock ? "BLOCK" : hasConfirm ? "CONFIRM" : "ALLOW";

  const gates = [
    { id: "G1", name: "VPI & Unicode", status: gate1Status },
    { id: "G2", name: "2D IFC Taint", status: gate2Status },
    { id: "G3", name: "±12px & Consent", status: gate3Status },
    { id: "G4", name: "TOCTOU Hash", status: gate4Status },
    { id: "G5", name: "Secret & IDNA", status: gate5Status },
  ];

  // Anti-gaming posture arithmetic:
  // Any BLOCK floors posture to 0; BYPASSED gates cost -20 each; UNVERIFIED gates cost -15 each.
  const bypassedCount = gates.filter((g) => g.status === "BYPASSED").length;
  const unverifiedCount = gates.filter((g) => g.status === "UNVERIFIED").length;
  const riskScore = computeRiskScore(findings);
  const posture =
    decision === "BLOCK"
      ? 0
      : Math.max(0, 100 - riskScore - bypassedCount * 20 - unverifiedCount * 15);

  const res = {
    decision,
    riskScore,
    posture,
    gates,
    findings,
    nextTaintState: taint,
    ifcLabel,
    redactedIr: scrubbedIr,
    brokerAction,
    metadata: {
      activeWindow: activeWindow?.title || null,
      activeOrigin: activeWindow?.origin || null,
      activeStackIndex: activeWindow?.stackIndex ?? null,
      jitterMarginPx: mergedPolicy.jitterMarginPx,
      monitorsCount: topology.length,
      bypassedGates: bypassedCount,
      unverifiedGates: unverifiedCount,
    },
  };

  if (decision === "CONFIRM") {
    res.actionCard = buildVerifiableActionCard({
      ir,
      evaluation: res,
      scene,
      zone: matchedSensitiveZone,
    });
  }

  return res;
}
