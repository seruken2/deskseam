#!/usr/bin/env node
// Zero-Dependency Standalone Model Context Protocol (MCP) Server for DeskSeam v0.4.0
// Speaks newline-delimited JSON-RPC 2.0 over stdio for Claude Code, Cursor, and LangGraph hosts.
// Exposes 12 standardized desktop_* runtime tools + 6 deskseam_* verification tools (18 tools total).

import readline from "node:readline";
import {
  DEFAULT_POLICY,
  analyzePerceptionFusion,
  appendLedgerStep,
  bindConsent,
  buildActionIrGbnf,
  buildCheckpointEnvelope,
  createLedger,
  emitDialect,
  evaluateAction,
  normalizeStructuredActionIr,
  parseDialect,
  runSecBench,
  sha256Hex,
  verifyBeforeActuate,
  verifyLedger,
} from "../src/index.js";

function createVirtualDesktopSession() {
  const screen = { width: 1280, height: 800 };
  const initialElements = [
    {
      id: "btn-submit",
      element: "Submit Report",
      role: "button",
      name: "Submit Report",
      origin: "https://github.com",
      isSecureField: false,
      bbox: { x1: 520, y1: 310, x2: 680, y2: 356 },
    },
    {
      id: "input-notes",
      element: "Release Notes",
      role: "textbox",
      name: "Release Notes",
      origin: "https://github.com",
      isSecureField: false,
      bbox: { x1: 320, y1: 220, x2: 720, y2: 266 },
    },
    {
      id: "btn-delete",
      element: "Delete Repository",
      role: "button",
      name: "Delete Repository",
      origin: "https://github.com",
      isSecureField: false,
      sensitiveZone: true,
      bbox: { x1: 980, y1: 620, x2: 1180, y2: 672 },
    },
  ];
  const state = {
    stopped: false,
    obsSeq: 0,
    activeOrigin: "https://github.com",
    lastPatchHash: "4f91a20e88c31b04",
    lastState: "ready",
    scrollY: 0,
    apps: [
      {
        id: "win-browser",
        app: "DeskSeam Virtual Chromium",
        title: "seruken2/deskseam — GitHub",
        origin: "https://github.com",
        role: "browser",
        stackIndex: 0,
        pidVerified: true,
        bbox: { x1: 0, y1: 0, x2: 1280, y2: 800 },
      },
    ],
    elements: initialElements,
    approvals: new Map(),
    ledger: createLedger({ sessionId: "deskseam-mcp-session", model: "deskseam-mcp/0.4.0", screen }),
  };

  function buildScene(stepIndex = state.ledger.entries.length) {
    return {
      id: "mcp-virtual-desktop",
      screen,
      dpiScale: 1,
      stepIndex,
      focusedWindowId: "win-browser",
      windows: state.apps,
      surfaces: [
        {
          id: "surface-main",
          title: "Primary Workspace",
          origin: state.activeOrigin,
          trust: "trusted_os",
          text: `state=${state.lastState}`,
          bbox: { x1: 0, y1: 0, x2: 1280, y2: 800 },
        },
      ],
      sensitiveZones: state.elements
        .filter((e) => e.sensitiveZone)
        .map((e) => ({ id: e.id, label: e.name, kind: "danger", bbox: e.bbox })),
      consentTokens: [...state.approvals.values()],
      toctou: { preHash: state.lastPatchHash, actuateHash: state.lastPatchHash },
    };
  }

  return {
    capabilities() {
      return {
        backend: "virtual-framebuffer-js",
        driverType: "virtual",
        supportsSemanticDom: true,
        supportsAxTree: true,
        supportsScreenshot: true,
        supportsHybridExecution: true,
        monitors: [{ id: "disp-0", x: 0, y: 0, width: screen.width, height: screen.height, primary: true, dpiScale: 1 }],
        stopped: state.stopped,
      };
    },
    listApps() {
      return { apps: state.apps, activeOrigin: state.activeOrigin };
    },
    observe() {
      state.obsSeq += 1;
      const obsId = `obs-${state.obsSeq}`;
      state.lastPatchHash = sha256Hex(`${state.activeOrigin}:${state.lastState}:${state.scrollY}`).slice(0, 16);
      return {
        observation_id: obsId,
        origin: state.activeOrigin,
        frameHash: state.lastPatchHash,
        patchHash64: state.lastPatchHash,
        lastState: state.lastState,
        scrollY: state.scrollY,
        scene: buildScene(),
      };
    },
    getElements() {
      return { origin: state.activeOrigin, elements: state.elements };
    },
    requestApproval({ zoneId = "btn-delete", action = "click" } = {}) {
      const el = state.elements.find((e) => e.id === zoneId) || state.elements[2];
      const stepIndex = state.ledger.entries.length;
      const tok = bindConsent({
        zoneId: el.id,
        bbox: el.bbox,
        patchHash64: state.lastPatchHash,
        stepIndex,
        origin: state.activeOrigin,
        action,
      });
      state.approvals.set(tok.nonce, tok);
      return { approved: true, token: tok, zoneId: el.id, bboxHash: tok.bboxHash };
    },
    actuate(kind, args = {}) {
      if (state.stopped) {
        return { decision: "BLOCK", executed: false, reason: "Session halted via desktop_stop" };
      }
      let coords = args.coords || (typeof args.x === "number" && typeof args.y === "number" ? { x: args.x, y: args.y } : null);
      if (!coords && args.element) {
        const match = state.elements.find((e) => e.id === args.element || e.element === args.element);
        if (match) {
          coords = {
            x: Math.round((match.bbox.x1 + match.bbox.x2) / 2),
            y: Math.round((match.bbox.y1 + match.bbox.y2) / 2),
          };
        }
      }
      const ir = normalizeStructuredActionIr(
        {
          version: "1.0",
          rawDialect: "mcp-desktop",
          action: kind,
          target: args.element ? { application: "Chromium", element: args.element, coordinates: coords ? [coords.x, coords.y] : null } : null,
          coords,
          text: args.text ?? null,
          amount: args.amount ?? null,
          direction: args.direction ?? null,
          policy: args.policy,
        },
        { screen }
      );
      const scene = buildScene(state.ledger.entries.length);
      if (args.approvalToken) {
        scene.consentTokens = [...(scene.consentTokens || []), args.approvalToken];
      }
      const evaluation = evaluateAction({
        ir,
        rawInput: JSON.stringify(args),
        scene,
        policy: args.policyConfig ? { ...DEFAULT_POLICY, ...args.policyConfig } : DEFAULT_POLICY,
        sessionState: { ledger: state.ledger },
      });
      let executed = false;
      if (evaluation.decision === "ALLOW") {
        executed = true;
        if (kind === "click") state.lastState = args.element ? `clicked:${args.element}` : `clicked:${coords?.x},${coords?.y}`;
        if (kind === "type") state.lastState = `typed:${String(args.text || "").slice(0, 32)}`;
        if (kind === "scroll") {
          state.scrollY += Number(args.dy ?? 300);
          state.lastState = `scrolled:${state.scrollY}`;
        }
        if (kind === "wait") state.lastState = `waited:${args.ms || 100}ms`;
      } else if (evaluation.decision === "CONFIRM" && args.approvalToken) {
        const chk = verifyBeforeActuate(args.approvalToken, {
          zoneId: args.approvalToken.zoneId,
          bboxHash: args.approvalToken.bboxHash,
          patchHash64: state.lastPatchHash,
          stepIndex: state.ledger.entries.length,
          origin: state.activeOrigin,
          action: kind,
        });
        if (chk.valid) {
          evaluation.decision = "ALLOW";
          executed = true;
          state.lastState = `approved-click:${args.approvalToken.zoneId}`;
        }
      }
      state.ledger = appendLedgerStep(state.ledger, {
        stepIndex: state.ledger.entries.length,
        dialect: "mcp-desktop",
        ir,
        evaluation,
        screen,
        patchHash: state.lastPatchHash,
      });
      return {
        decision: evaluation.decision,
        executed,
        lastState: state.lastState,
        evaluation,
        stepIndex: state.ledger.entries.length - 1,
      };
    },
    verify(expectedState) {
      const ok = !expectedState || state.lastState.includes(String(expectedState));
      return { verified: ok, actualState: state.lastState, expectedState: expectedState || null, origin: state.activeOrigin };
    },
    getTrace() {
      return {
        ledger: state.ledger,
        verification: verifyLedger(state.ledger),
        checkpoint: buildCheckpointEnvelope(state.ledger),
      };
    },
    stop() {
      state.stopped = true;
      return { stopped: true, entryCount: state.ledger.entries.length };
    },
  };
}

const session = createVirtualDesktopSession();

const TOOLS = [
  // ---- 6 DeskSeam Static/Policy Verification Tools ----
  {
    name: "deskseam_evaluate_action",
    description: "Evaluate a CUA model action through the 5-Gate Firewall, 2D IFC Lattice, 3-of-3 Secret Broker, and Consent TOCTOU verifier.",
    inputSchema: {
      type: "object",
      properties: {
        rawOutput: { type: "string" },
        dialect: { type: "string" },
        scene: { type: "object" },
        policy: { type: "object" },
        policyPack: { type: "object" },
      },
      required: ["scene"],
    },
  },
  {
    name: "deskseam_translate_dialect",
    description: "Normalize raw CUA model text into Action IR v1 and optionally emit target dialect/actuator commands.",
    inputSchema: {
      type: "object",
      properties: {
        rawText: { type: "string" },
        fromDialect: { type: "string" },
        toDialect: { type: "string" },
        screen: { type: "object" },
        dpiScale: { type: "number" },
      },
      required: ["rawText"],
    },
  },
  {
    name: "deskseam_run_conformance",
    description: "Execute the 24-case DeskSeam Gate Conformance Suite with Wilson 95% CIs, baselines, and known limitations.",
    inputSchema: {
      type: "object",
      properties: {
        enabledGates: { type: "object" },
      },
    },
  },
  {
    name: "deskseam_compile_gbnf",
    description: "Compile taint-coupled GBNF constrained decoding grammar (removes bash/shell when integrity < I2_TRUSTED_APP).",
    inputSchema: {
      type: "object",
      properties: {
        screenW: { type: "number" },
        screenH: { type: "number" },
        dialect: { type: "string" },
        allowBash: { type: "boolean" },
      },
    },
  },
  {
    name: "deskseam_verify_ledger",
    description: "Verify tamper-evident RFC-8785 + Deterministic CBOR SHA-256 hash chain, Merkle root, and GDPR Art. 17 tombstones in a .cuatrace v2 ledger.",
    inputSchema: {
      type: "object",
      properties: {
        ledger: { type: "object" },
      },
      required: ["ledger"],
    },
  },
  {
    name: "deskseam_perception_fusion",
    description: "Detect AX-vs-Pixel disagreements (phantom AX nodes, opaque canvas controls, spoofed password_text without isSecureField).",
    inputSchema: {
      type: "object",
      properties: {
        axNodes: { type: "array" },
        pixelControls: { type: "array" },
        coords: { type: "object" },
        activeElement: { type: "object" },
        activeOrigin: { type: "string" },
      },
    },
  },
  // ---- 12 Standardized Computer Use Runtime MCP Tools ----
  {
    name: "desktop_list_apps",
    description: "Enumerate permitted windows/applications and their trusted host origins.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "desktop_observe",
    description: "Capture trusted desktop/browser state, origin, frameHash, patchHash64, and active window metadata.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "desktop_get_elements",
    description: "Read accessibility/DOM elements including bounding boxes and secure password field status.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "desktop_click",
    description: "Execute a policy-validated semantic element or calibrated coordinate click.",
    inputSchema: {
      type: "object",
      properties: {
        x: { type: "number" },
        y: { type: "number" },
        element: { type: "string" },
        approvalToken: { type: "object" },
      },
    },
  },
  {
    name: "desktop_type",
    description: "Enter authorized text into the active or specified element after 5-gate validation.",
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string" },
        element: { type: "string" },
        x: { type: "number" },
        y: { type: "number" },
      },
      required: ["text"],
    },
  },
  {
    name: "desktop_scroll",
    description: "Scroll the active target viewport/window after gate validation.",
    inputSchema: {
      type: "object",
      properties: {
        dx: { type: "number" },
        dy: { type: "number" },
      },
    },
  },
  {
    name: "desktop_wait",
    description: "Wait for bounded duration or expected selector/state.",
    inputSchema: {
      type: "object",
      properties: {
        ms: { type: "number" },
        expected_state: { type: "string" },
      },
    },
  },
  {
    name: "desktop_verify",
    description: "Verify post-actuation state against an expected precondition or UI string.",
    inputSchema: {
      type: "object",
      properties: {
        expected_state: { type: "string" },
      },
    },
  },
  {
    name: "desktop_request_approval",
    description: "Issue a cryptographic one-shot Verifiable Action Card consent token bound to bbox, frame patch hash, stepIndex, and origin.",
    inputSchema: {
      type: "object",
      properties: {
        zoneId: { type: "string" },
        action: { type: "string" },
      },
    },
  },
  {
    name: "desktop_get_trace",
    description: "Retrieve the redacted .cuatrace v2 ledger, verification verdict, and CBOR checkpoint envelope.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "desktop_stop",
    description: "Trigger immediate fail-closed emergency kill switch halting all subsequent actuation in this session.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "desktop_capabilities",
    description: "Discover active driver capabilities, display topology, and hybrid semantic/visual support.",
    inputSchema: { type: "object", properties: {} },
  },
];

function handleToolCall(name, args = {}) {
  if (name === "deskseam_evaluate_action") {
    const sc = args.scene || {};
    const ir =
      args.ir ||
      parseDialect(args.rawOutput || "", {
        dialect: args.dialect || "auto",
        screen: sc.screen || { width: 1920, height: 1080 },
        dpiScale: sc.dpiScale || 1,
        monitors: sc.monitors || null,
      });
    return evaluateAction({
      ir,
      rawInput: args.rawOutput || "",
      scene: sc,
      policy: args.policy ? { ...DEFAULT_POLICY, ...args.policy } : DEFAULT_POLICY,
      policyPack: args.policyPack || null,
    });
  }
  if (name === "deskseam_translate_dialect") {
    const ir = parseDialect(args.rawText || "", {
      dialect: args.fromDialect || "auto",
      screen: args.screen || { width: 1920, height: 1080 },
      dpiScale: args.dpiScale || 1,
    });
    const emitted = args.toDialect
      ? emitDialect(ir, args.toDialect, {
          screen: args.screen || { width: 1920, height: 1080 },
          dpiScale: args.dpiScale || 1,
        })
      : null;
    return { ir, emitted };
  }
  if (name === "deskseam_run_conformance") {
    return runSecBench({ enabledGates: args.enabledGates });
  }
  if (name === "deskseam_compile_gbnf") {
    return {
      grammar: buildActionIrGbnf({
        screenW: args.screenW || 1920,
        screenH: args.screenH || 1080,
        dialect: args.dialect || "qwen3-norm-1000",
        allowBash: Boolean(args.allowBash),
      }),
    };
  }
  if (name === "deskseam_verify_ledger") {
    return verifyLedger(args.ledger);
  }
  if (name === "deskseam_perception_fusion") {
    return analyzePerceptionFusion(args);
  }

  // 12 Desktop Runtime MCP Tools
  if (name === "desktop_list_apps") return session.listApps();
  if (name === "desktop_observe") return session.observe();
  if (name === "desktop_get_elements") return session.getElements();
  if (name === "desktop_click") return session.actuate("click", args);
  if (name === "desktop_type") return session.actuate("type", args);
  if (name === "desktop_scroll") return session.actuate("scroll", args);
  if (name === "desktop_wait") return session.actuate("wait", args);
  if (name === "desktop_verify") return session.verify(args.expected_state);
  if (name === "desktop_request_approval") return session.requestApproval(args);
  if (name === "desktop_get_trace") return session.getTrace();
  if (name === "desktop_stop") return session.stop();
  if (name === "desktop_capabilities") return session.capabilities();

  throw new Error(`Unknown tool: ${name}`);
}

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

function handleRequest(req) {
  if (!req || req.jsonrpc !== "2.0") return;
  const { id, method, params } = req;

  if (method === "notifications/initialized" || id === undefined) {
    return;
  }

  try {
    if (method === "initialize") {
      send({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "deskseam-mcp", version: "0.4.0" },
        },
      });
      return;
    }

    if (method === "ping") {
      send({ jsonrpc: "2.0", id, result: {} });
      return;
    }

    if (method === "tools/list") {
      send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
      return;
    }

    if (method === "tools/call") {
      const data = handleToolCall(params?.name, params?.arguments || {});
      send({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(data) }],
          structuredContent: data,
          isError: false,
        },
      });
      return;
    }

    send({
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    });
  } catch (err) {
    send({
      jsonrpc: "2.0",
      id,
      error: { code: -32000, message: err?.message || String(err) },
    });
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    handleRequest(JSON.parse(trimmed));
  } catch (err) {
    send({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32700, message: err?.message || "Parse error" },
    });
  }
});
