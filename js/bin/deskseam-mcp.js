#!/usr/bin/env node
// Zero-Dependency Standalone Model Context Protocol (MCP) Server for DeskSeam v0.3.0
// Speaks newline-delimited JSON-RPC 2.0 over stdio for Claude Code, Cursor, and LangGraph hosts.

import readline from "node:readline";
import {
  DEFAULT_POLICY,
  analyzePerceptionFusion,
  buildActionIrGbnf,
  emitDialect,
  evaluateAction,
  parseDialect,
  runSecBench,
  verifyLedger,
} from "../src/index.js";

const TOOLS = [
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
          serverInfo: { name: "deskseam-mcp", version: "0.3.0" },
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
