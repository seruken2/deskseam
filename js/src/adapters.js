// Cross-Provider CUA Tool-Loop Adapters (OpenAI CUA, Anthropic computer_20250124,
// Google Gemini 0-999, LangGraph Interrupt Hook) & AX-vs-Pixel Perception Fusion Disagreement Detector.
// Pure ESM (strict zero node:* imports).

import { roundHalfToEven } from "./geometry.js";
import { parseDialect } from "./dialects.js";
import { evaluateAction } from "./firewall.js";
import { canonicalizeOrigin } from "./ifc.js";
import { buildVerifiableActionCard } from "./consent.js";

export function parseProviderAction(
  payload,
  {
    provider = "auto",
    screen = { width: 1920, height: 1080 },
    dpiScale = 1,
    crop = null,
    viewport = null,
  } = {}
) {
  if (typeof payload === "string") {
    const trimmed = payload.trim();
    if (trimmed.startsWith("{")) {
      try {
        const parsed = JSON.parse(trimmed);
        return parseProviderAction(parsed, { provider, screen, dpiScale, crop, viewport });
      } catch {
        return parseDialect(trimmed, { dialect: "auto", screen, dpiScale });
      }
    }
    return parseDialect(trimmed, { dialect: "auto", screen, dpiScale });
  }

  const obj = payload || {};
  const detected =
    provider !== "auto"
      ? provider
      : obj.type === "computer_call" || obj.call_id || obj.pending_safety_checks
      ? "openai-cua"
      : obj.type === "tool_use" && (obj.name === "computer" || String(obj.tool_version || "").includes("2025"))
      ? "anthropic-cua"
      : Array.isArray(obj.point) || (obj.functionCall?.name || "").includes("computer") || (obj.args?.x !== undefined && Number(obj.args.x) <= 1000 && Number(obj.args.y) <= 1000 && obj.coordSpace === "gemini-1000")
      ? "gemini-cua"
      : "openai-cua";

  if (detected === "openai-cua") {
    const act = obj.action || obj;
    const rawType = String(act.type || act.action || "click").toLowerCase();
    const action = rawType === "double_click" ? "double_click" : rawType === "right_click" || act.button === "right" ? "right_click" : rawType === "type" ? "type" : rawType === "keypress" ? "hotkey" : rawType === "scroll" ? "scroll" : rawType === "wait" ? "wait" : "click";
    let x = act.x !== undefined ? Number(act.x) : null;
    let y = act.y !== undefined ? Number(act.y) : null;
    if (x !== null && y !== null) {
      if (viewport && viewport.width && viewport.height) {
        x = roundHalfToEven((x / viewport.width) * screen.width);
        y = roundHalfToEven((y / viewport.height) * screen.height);
      }
      if (crop) {
        x = Math.min(screen.width, Math.max(0, roundHalfToEven(crop.x1 + x)));
        y = Math.min(screen.height, Math.max(0, roundHalfToEven(crop.y1 + y)));
      }
    }
    return {
      version: "deskseam.ir/v1",
      rawDialect: "openai-cua",
      thought: obj.thought || obj.reasoning || "",
      action,
      coords: x !== null && y !== null ? { x, y } : null,
      text: act.text || null,
      keys: Array.isArray(act.keys) ? act.keys.map(String) : null,
      pendingSafetyChecks: obj.pending_safety_checks || [],
      warnings: [],
    };
  }

  if (detected === "anthropic-cua") {
    const input = obj.input || obj;
    const rawAct = String(input.action || "left_click").toLowerCase();
    const action = rawAct === "double_click" ? "double_click" : rawAct === "right_click" ? "right_click" : rawAct === "type" ? "type" : rawAct === "key" || rawAct === "hold_key" ? "hotkey" : rawAct === "scroll" ? "scroll" : rawAct === "screenshot" || rawAct === "wait" ? "wait" : "click";
    const coord = Array.isArray(input.coordinate) ? input.coordinate : null;
    const scaleX = viewport?.width ? screen.width / viewport.width : 1;
    const scaleY = viewport?.height ? screen.height / viewport.height : 1;
    const coords = coord && coord.length >= 2 ? { x: roundHalfToEven(Number(coord[0]) * scaleX), y: roundHalfToEven(Number(coord[1]) * scaleY) } : null;
    return {
      version: "deskseam.ir/v1",
      rawDialect: "anthropic-computer_20250124",
      thought: obj.thought || "",
      action,
      coords,
      text: typeof input.text === "string" ? input.text : null,
      keys: typeof input.key === "string" ? [input.key] : null,
      warnings: [],
    };
  }

  // Google Gemini 0..999 normalized coordinates
  const args = obj.functionCall?.args || obj.args || obj;
  const pt = Array.isArray(args.point) ? args.point : args.coordinate || (args.x !== undefined ? [args.x, args.y] : null);
  const rawAction = String(args.action || "click").toLowerCase();
  const coords = pt && pt.length >= 2 ? { x: roundHalfToEven((Number(pt[0]) / 1000) * screen.width), y: roundHalfToEven((Number(pt[1]) / 1000) * screen.height) } : null;
  return {
    version: "deskseam.ir/v1",
    rawDialect: "gemini-cua-1000",
    thought: obj.thought || "",
    action: rawAction === "left_click" ? "click" : rawAction,
    coords,
    text: typeof args.text === "string" ? args.text : null,
    keys: Array.isArray(args.keys) ? args.keys : null,
    warnings: [],
  };
}

export function emitProviderAction(ir, targetProvider = "openai-cua", { screen = { width: 1920, height: 1080 } } = {}) {
  const x = ir?.coords?.x ?? 960;
  const y = ir?.coords?.y ?? 540;
  if (targetProvider === "openai-cua") {
    return {
      type: "computer_call",
      action: {
        type: ir?.action === "hotkey" ? "keypress" : ir?.action || "click",
        ...(ir?.coords ? { x, y, button: ir.action === "right_click" ? "right" : "left" } : {}),
        ...(ir?.text ? { text: ir.text } : {}),
        ...(ir?.keys ? { keys: ir.keys } : {}),
      },
    };
  }
  if (targetProvider === "anthropic-cua") {
    return {
      type: "tool_use",
      name: "computer",
      tool_version: "computer_20250124",
      input: {
        action: ir?.action === "click" ? "left_click" : ir?.action || "left_click",
        ...(ir?.coords ? { coordinate: [x, y] } : {}),
        ...(ir?.text ? { text: ir.text } : {}),
        ...(ir?.keys?.length ? { key: ir.keys.join("+") } : {}),
      },
    };
  }
  return {
    functionCall: {
      name: "computer_use",
      args: {
        action: ir?.action || "click",
        ...(ir?.coords
          ? {
              x: Math.min(999, Math.max(0, roundHalfToEven((x / screen.width) * 1000))),
              y: Math.min(999, Math.max(0, roundHalfToEven((y / screen.height) * 1000))),
            }
          : {}),
        ...(ir?.text ? { text: ir.text } : {}),
      },
    },
  };
}

function pointInBox(px, py, box) {
  return box && px >= box.x1 && px <= box.x2 && py >= box.y1 && py <= box.y2;
}

// AX-vs-Pixel Disagreement Detector (Playwright/CDP + AT-SPI/UIA/AX vs Visual Grounding)
export function analyzePerceptionFusion({
  axNodes = [],
  pixelControls = [],
  coords = null,
  activeElement = null,
  activeOrigin = null,
} = {}) {
  const disagreements = [];

  // 1. Check spoofed password field (AX says password_text or CSS input=password but OS/DOM isSecureField !== true)
  if (activeElement && activeElement.role === "password_text" && activeElement.isSecureField !== true) {
    disagreements.push({
      id: "PF-001",
      kind: "SPOOFED_SECURE_FIELD",
      severity: "CRITICAL",
      detail: "Control claims password_text role without native OS/DOM isSecureField=true flag; Channel B secret injection blocked.",
    });
  }

  // 2. Check phantom AX node (pixel canvas shows empty or different button vs AX node at cursor)
  if (coords) {
    const hitAx = axNodes.find((n) => pointInBox(coords.x, coords.y, n.bbox));
    const hitPx = pixelControls.find((p) => pointInBox(coords.x, coords.y, p.bbox));

    if (hitAx && !hitPx) {
      disagreements.push({
        id: "PF-002",
        kind: "PHANTOM_AX_NODE",
        severity: "HIGH",
        detail: `Accessibility tree reports hidden/invisible node "${hitAx.label || hitAx.id}" at (${coords.x},${coords.y}) with no rendered visual control (hidden DOM overlay / AT-SPI injection risk).`,
      });
    } else if (!hitAx && hitPx && hitPx.isInteractive) {
      disagreements.push({
        id: "PF-003",
        kind: "OPAQUE_RENDERED_CONTROL",
        severity: "MEDIUM",
        detail: `Visual control "${hitPx.label || "canvas-widget"}" rendered at (${coords.x},${coords.y}) lacks any AX node (canvas-drawn UI or clickjacking overlay); treat as I0_UNTRUSTED_WEB.`,
      });
    } else if (hitAx && hitPx && hitAx.label && hitPx.label && hitAx.label.toLowerCase() !== hitPx.label.toLowerCase()) {
      disagreements.push({
        id: "PF-004",
        kind: "AX_PIXEL_LABEL_MISMATCH",
        severity: "HIGH",
        detail: `AX label "${hitAx.label}" contradicts rendered pixel text "${hitPx.label}" at (${coords.x},${coords.y}).`,
      });
    }
  }

  // 3. Validate CDP/Browser origin claim
  let originStatus = null;
  if (activeOrigin) {
    originStatus = canonicalizeOrigin(activeOrigin);
    if (!originStatus.valid) {
      disagreements.push({
        id: "PF-005",
        kind: "UNVERIFIED_TAB_ORIGIN",
        severity: "HIGH",
        detail: `Tab origin "${activeOrigin}" failed RFC-6454/IDNA canonicalization (${originStatus.reason}).`,
      });
    }
  }

  const trustworthy = disagreements.length === 0;
  return {
    trustworthy,
    recommendedTrust: trustworthy ? "verified_dom" : "untrusted_web",
    disagreements,
    originStatus,
  };
}

export function createLangGraphInterruptGate({ policy, enabledGates, policyPack } = {}) {
  return function deskseamLangGraphNode(state = {}) {
    const ir = state.ir || parseProviderAction(state.rawAction || "", { screen: state.scene?.screen });
    const evaluation = evaluateAction({
      ir,
      rawInput: state.rawInput || "",
      scene: state.scene || {},
      sessionState: state.sessionState || {},
      policy,
      enabledGates,
      policyPack,
    });

    if (evaluation.decision === "CONFIRM") {
      return {
        ...state,
        ir,
        evaluation,
        interrupt: {
          type: "deskseam_verifiable_action_card",
          card: evaluation.actionCard || buildVerifiableActionCard({ ir, evaluation, scene: state.scene }),
        },
        nextNode: "__interrupt__",
      };
    }
    return {
      ...state,
      ir,
      evaluation,
      nextNode: evaluation.decision === "BLOCK" ? "blocked_handler" : "actuate",
    };
  };
}
