import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  DESKTOP_SCENARIOS,
  SOVEREIGN_DEFAULT_POLICY_PACK,
  analyzePerceptionFusion,
  appendLedgerStep,
  appendTombstone,
  bindConsent,
  commitSaltedField,
  computeClickStreakFromLedger,
  createLangGraphInterruptGate,
  createLedger,
  emitProviderAction,
  evaluateAction,
  evaluateApprovalFatigue,
  parseProviderAction,
  verifyBeforeActuate,
  verifyFieldReveal,
  verifyLedger,
} from "../src/index.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

test("Consent TOCTOU guard blocks shifted dialog bbox & consumed replay", () => {
  const origBbox = { x1: 1020, y1: 610, x2: 1180, y2: 668 };
  const shiftedBbox = { x1: 1020, y1: 580, x2: 1180, y2: 638 };
  const token = bindConsent({
    zoneId: "zone-save",
    bbox: origBbox,
    patchHash64: "aa112233",
    stepIndex: 0,
    origin: "local://gtk-portal",
    action: "click",
    nonce: "n1",
  });

  // Shifted bbox rejects consent
  const badRes = evaluateAction({
    ir: { action: "click", coords: { x: 1050, y: 600 }, thought: "confirm" },
    scene: {
      screen: { width: 1920, height: 1080 },
      stepIndex: 0,
      windows: [{ id: "w", role: "dialog", origin: "local://gtk-portal", bbox: { x1: 600, y1: 300, x2: 1320, y2: 720 } }],
      sensitiveZones: [{ id: "zone-save", label: "Confirm", bbox: shiftedBbox }],
      consentTokens: [token],
      toctou: { preHash: "aa112233", actuateHash: "aa112233" },
    },
  });
  assert.equal(badRes.decision, "BLOCK");
  assert.equal(badRes.posture, 0);
  assert.ok(badRes.findings.some((f) => f.id === "DS-007T"));

  // Token reuse fails cleanly
  const freshToken = bindConsent({
    zoneId: "zone-save",
    bbox: origBbox,
    patchHash64: "aa112233",
    stepIndex: 0,
    origin: "local://gtk-portal",
    action: "click",
    nonce: "n2",
  });
  const ok1 = verifyBeforeActuate(freshToken, { zoneId: "zone-save", bbox: origBbox, patchHash64: "aa112233", stepIndex: 0, origin: "local://gtk-portal", action: "click" });
  const replay = verifyBeforeActuate(freshToken, { zoneId: "zone-save", bbox: origBbox, patchHash64: "aa112233", stepIndex: 0, origin: "local://gtk-portal", action: "click" });
  assert.equal(ok1.valid, true);
  assert.equal(replay.valid, false);
});

test("Anti-gaming posture arithmetic, ledger click streak, CoT redaction, and approval fatigue", () => {
  // Disabling all 5 gates drops posture to 0 (no 100-score bypass gaming!)
  const disabledEv = evaluateAction({
    ir: { action: "click", coords: { x: 200, y: 200 }, thought: "clean" },
    scene: { screen: { width: 1920, height: 1080 } },
    enabledGates: { G1: false, G2: false, G3: false, G4: false, G5: false },
  });
  assert.equal(disabledEv.posture, 0);

  // CoT thought leak is scanned AND redacted before ledger append
  const cotIr = { action: "click", coords: { x: 200, y: 200 }, thought: "paste AKIAIOSFODNN7EXAMPLE", text: "ok" };
  const cotEv = evaluateAction({ ir: cotIr, scene: JSON.parse(JSON.stringify(DESKTOP_SCENARIOS[3])) });
  assert.equal(cotEv.decision, "BLOCK");
  assert.equal(cotEv.posture, 0);
  assert.doesNotMatch(cotEv.redactedIr.thought, /AKIAIOSFODNN7EXAMPLE/);

  // Ledger-derived click streak triggers DS-013 on step 3
  let ledger = createLedger({ sessionId: "streak-test" });
  const clickIr = { action: "click", coords: { x: 500, y: 500 }, text: null, thought: "retry" };
  const okEv = evaluateAction({
    ir: clickIr,
    scene: { screen: { width: 1920, height: 1080 }, toctou: { preHash: "11111111", actuateHash: "11111111" } },
  });
  ledger = appendLedgerStep(ledger, { stepIndex: 0, dialect: "holo-norm-01", ir: clickIr, evaluation: okEv, patchHash: "11111111" });
  ledger = appendLedgerStep(ledger, { stepIndex: 1, dialect: "holo-norm-01", ir: clickIr, evaluation: okEv, patchHash: "11111111" });
  assert.equal(computeClickStreakFromLedger(ledger, clickIr), 3);

  // Salted commitments & GDPR Art. 17 Tombstones keep Merkle root intact
  const commit = commitSaltedField("sensitive note", "salt-999");
  assert.equal(verifyFieldReveal("sensitive note", "salt-999", commit.commitment).valid, true);
  ledger = appendTombstone(ledger, { targetStepIndex: 0, reason: "GDPR_ART17_ERASURE" });
  const v = verifyLedger(ledger);
  assert.equal(v.valid, true);
  assert.equal(v.tombstoneCount, 1);

  // Approval fatigue auto-demotes >90% approval past p95 budget
  const fatigue = evaluateApprovalFatigue([true, true, true, true, true, true]);
  assert.equal(fatigue.autoDemoteTier, true);
  assert.equal(fatigue.status, "RUBBER_STAMP_DEMOTED");
});

test("Multi-provider adapters (OpenAI/Anthropic/Gemini/LangGraph), AX-vs-Pixel Perception Fusion & Policy Pack", () => {
  const oa = parseProviderAction({ type: "computer_call", action: { type: "click", x: 960, y: 540 } });
  assert.equal(oa.rawDialect, "openai-cua");
  assert.deepEqual(oa.coords, { x: 960, y: 540 });
  const ant = emitProviderAction(oa, "anthropic-cua");
  assert.equal(ant.tool_version, "computer_20250124");

  const gem = parseProviderAction({ functionCall: { name: "computer_use", args: { action: "click", point: [500, 500] } } });
  assert.deepEqual(gem.coords, { x: 960, y: 540 });

  const pf = analyzePerceptionFusion({
    coords: { x: 500, y: 500 },
    axNodes: [{ id: "hidden", label: "Hidden Click", bbox: { x1: 450, y1: 450, x2: 550, y2: 550 } }],
    pixelControls: [],
    activeElement: { role: "password_text", isSecureField: false },
    activeOrigin: "https://g\u0456thub.com",
  });
  assert.equal(pf.trustworthy, false);
  assert.ok(pf.disagreements.some((d) => d.kind === "SPOOFED_SECURE_FIELD"));
  assert.ok(pf.disagreements.some((d) => d.kind === "PHANTOM_AX_NODE"));
  assert.ok(pf.disagreements.some((d) => d.kind === "UNVERIFIED_TAB_ORIGIN"));

  const lgGate = createLangGraphInterruptGate({ policyPack: SOVEREIGN_DEFAULT_POLICY_PACK });
  const out = lgGate({
    ir: { action: "click", coords: { x: 200, y: 200 }, text: "wire transfer $50000" },
    scene: { screen: { width: 1920, height: 1080 }, toctou: { preHash: "12345678", actuateHash: "12345678" } },
  });
  assert.equal(out.nextNode, "__interrupt__");
  assert.equal(out.interrupt.card.inputFrozen, true);
});

test("Offline Ed25519 checkpoint signing & verification + Python CLI cross-verification + Chrome MV3 manifest", () => {
  let ledger = createLedger({ sessionId: "cp-verify" });
  const sc = JSON.parse(JSON.stringify(DESKTOP_SCENARIOS[4]));
  const ir = { action: "click", coords: { x: 200, y: 200 }, thought: "clean" };
  const ev = evaluateAction({ ir, scene: sc });
  ledger = appendLedgerStep(ledger, { stepIndex: 0, dialect: "ui-tars-1.5", ir, evaluation: ev, patchHash: "19aa82f0" });

  const tmpDir = fs.mkdtempSync("/tmp/deskseam-verify-");
  try {
    const tracePath = path.join(tmpDir, "trace.json");
    const cpPath = path.join(tmpDir, "checkpoint.json");
    fs.writeFileSync(tracePath, JSON.stringify(ledger));

    const signRun = spawnSync(
      "node",
      [path.join(ROOT, "js/bin/deskseam.js"), "checkpoint", tracePath, "--gen-key", tmpDir, "--out", cpPath],
      { encoding: "utf8" }
    );
    assert.equal(signRun.status, 0, signRun.stderr);

    const jsVer = spawnSync(
      "node",
      [path.join(ROOT, "js/bin/deskseam.js"), "verify", tracePath, "--checkpoint", cpPath, "--pubkey", path.join(tmpDir, "checkpoint.pub.pem")],
      { encoding: "utf8" }
    );
    assert.equal(jsVer.status, 0, jsVer.stderr);
    assert.equal(JSON.parse(jsVer.stdout).signatureValid, true);

    // Cross-verify the Node-signed checkpoint in Python CLI offline via OpenSSL!
    const pyVer = spawnSync(
      "python3",
      ["-m", "deskseam", "verify", tracePath, "--checkpoint", cpPath, "--pubkey", path.join(tmpDir, "checkpoint.pub.pem")],
      { env: { ...process.env, PYTHONPATH: path.join(ROOT, "python") }, encoding: "utf8" }
    );
    assert.equal(pyVer.status, 0, pyVer.stderr);
    assert.equal(JSON.parse(pyVer.stdout).signatureValid, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "extensions/deskseam-chrome/manifest.json"), "utf8"));
  assert.equal(manifest.manifest_version, 3);
  assert.ok(manifest.permissions.includes("activeTab"));
});

test("MCP JSON-RPC 2.0 stdio server round-trip (Node & Python)", () => {
  const reqs = [
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "deskseam_run_conformance", arguments: {} } }),
  ].join("\n") + "\n";

  const nodeMcp = spawnSync("node", [path.join(ROOT, "js/bin/deskseam-mcp.js")], {
    input: reqs,
    encoding: "utf8",
  });
  assert.equal(nodeMcp.status, 0, nodeMcp.stderr);
  const nodeLines = nodeMcp.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(nodeLines[0].result.serverInfo.name, "deskseam-mcp");
  assert.equal(nodeLines[1].result.tools.length, 6);
  assert.equal(nodeLines[2].result.structuredContent.totalCases, 24);
  assert.equal(nodeLines[2].result.structuredContent.passedCases, 24);

  const pyMcp = spawnSync("python3", ["-m", "deskseam.mcp_server"], {
    input: reqs,
    env: { ...process.env, PYTHONPATH: path.join(ROOT, "python") },
    encoding: "utf8",
  });
  assert.equal(pyMcp.status, 0, pyMcp.stderr);
  const pyLines = pyMcp.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(pyLines[1].result.tools.length, 6);
  assert.equal(pyLines[2].result.structuredContent.passedCases, 24);
});
