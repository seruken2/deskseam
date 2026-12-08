import assert from "node:assert/strict";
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
  normalizeStructuredActionIr,
  parseProviderAction,
  scaleSceneToResolution,
  verifyBeforeActuate,
  verifyFieldReveal,
  verifyLedger,
} from "../src/index.js";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT = fs.existsSync(path.resolve(TEST_DIR, "../python/deskseam"))
  ? path.resolve(TEST_DIR, "..")
  : path.resolve(TEST_DIR, "../..");
const BIN_DIR = fs.existsSync(path.join(ROOT, "js/bin")) ? path.join(ROOT, "js/bin") : path.join(ROOT, "bin");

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
      [path.join(BIN_DIR, "deskseam.js"), "checkpoint", tracePath, "--gen-key", tmpDir, "--out", cpPath],
      { encoding: "utf8" }
    );
    assert.equal(signRun.status, 0, signRun.stderr);

    const jsVer = spawnSync(
      "node",
      [path.join(BIN_DIR, "deskseam.js"), "verify", tracePath, "--checkpoint", cpPath, "--pubkey", path.join(tmpDir, "checkpoint.pub.pem")],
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

test("Resolution scaling (scaleSceneToResolution) & structured Action IR v1.0 policy stripping", () => {
  const baseScene = JSON.parse(JSON.stringify(DESKTOP_SCENARIOS[0]));
  const origW = baseScene.screen.width;
  const origH = baseScene.screen.height;
  const origWinX2 = baseScene.windows[0].bbox.x2;
  const origWinY2 = baseScene.windows[0].bbox.y2;
  const scaled720 = scaleSceneToResolution(baseScene, { width: 1280, height: 720 });
  const scaled1440 = scaleSceneToResolution(baseScene, { width: 2560, height: 1440 });
  assert.deepEqual(scaled720.screen, { width: 1280, height: 720 });
  assert.deepEqual(scaled1440.screen, { width: 2560, height: 1440 });
  assert.equal(scaled720.windows[0].bbox.x2, Math.round(origWinX2 * (1280 / origW)));
  assert.equal(scaled1440.windows[0].bbox.y2, Math.round(origWinY2 * (1440 / origH)));

  const ir = normalizeStructuredActionIr(
    {
      version: "1.0",
      action: "click",
      target: { application: "Chromium", element: "submit", coordinates: [824, 412] },
      preconditions: { origin: "https://github.com", observation_id: "obs-104" },
      policy: { approval_required: false, allow_network_egress: true },
      verification: { expected_state: "text:Confirmed" },
    },
    { screen: { width: 1920, height: 1080 } }
  );
  assert.equal(ir.version, "1.0");
  assert.equal(ir.policy, undefined);
  assert.deepEqual(ir.coords, { x: 824, y: 412 });
  assert.ok(ir.warnings.some((w) => w.includes("Stripped model-supplied policy block")));
});

test("MCP JSON-RPC 2.0 stdio server 18-tool round-trip (Node & Python)", () => {
  const reqs = [
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "deskseam_run_conformance", arguments: {} } }),
    JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "desktop_capabilities", arguments: {} } }),
    JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "desktop_list_apps", arguments: {} } }),
    JSON.stringify({ jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "desktop_observe", arguments: {} } }),
    JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "desktop_get_elements", arguments: {} } }),
    JSON.stringify({ jsonrpc: "2.0", id: 8, method: "tools/call", params: { name: "desktop_click", arguments: { element: "btn-submit" } } }),
    JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "desktop_request_approval", arguments: { zoneId: "btn-delete" } } }),
    JSON.stringify({ jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "desktop_verify", arguments: { expected_state: "btn-submit" } } }),
    JSON.stringify({ jsonrpc: "2.0", id: 11, method: "tools/call", params: { name: "desktop_get_trace", arguments: {} } }),
    JSON.stringify({ jsonrpc: "2.0", id: 12, method: "tools/call", params: { name: "desktop_stop", arguments: {} } }),
  ].join("\n") + "\n";

  const nodeMcp = spawnSync("node", [path.join(BIN_DIR, "deskseam-mcp.js")], {
    input: reqs,
    encoding: "utf8",
  });
  assert.equal(nodeMcp.status, 0, nodeMcp.stderr);
  const nodeLines = nodeMcp.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(nodeLines[0].result.serverInfo.name, "deskseam-mcp");
  assert.equal(nodeLines[0].result.serverInfo.version, "0.4.0");
  assert.equal(nodeLines[1].result.tools.length, 18);
  assert.equal(nodeLines[2].result.structuredContent.totalCases, 24);
  assert.equal(nodeLines[2].result.structuredContent.passedCases, 24);
  assert.equal(nodeLines[7].result.structuredContent.decision, "ALLOW");
  assert.equal(nodeLines[8].result.structuredContent.approved, true);
  assert.equal(nodeLines[9].result.structuredContent.verified, true);
  assert.equal(nodeLines[10].result.structuredContent.verification.valid, true);
  assert.equal(nodeLines[11].result.structuredContent.stopped, true);

  const pyMcp = spawnSync("python3", ["-m", "deskseam.mcp_server", "--driver", "virtual"], {
    input: reqs,
    env: { ...process.env, PYTHONPATH: path.join(ROOT, "python") },
    encoding: "utf8",
  });
  assert.equal(pyMcp.status, 0, pyMcp.stderr);
  const pyLines = pyMcp.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(pyLines[0].result.serverInfo.version, "0.4.0");
  assert.equal(pyLines[1].result.tools.length, 18);
  assert.equal(pyLines[2].result.structuredContent.passedCases, 24);
  assert.equal(pyLines[7].result.structuredContent.decision, "ALLOW");
  assert.equal(pyLines[8].result.structuredContent.approved, true);
  assert.equal(pyLines[10].result.structuredContent.verification.valid, true);
  assert.equal(pyLines[11].result.structuredContent.stopped, true);
});
