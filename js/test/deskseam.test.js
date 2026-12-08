import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import {
  DESKTOP_SCENARIOS,
  appendLedgerStep,
  buildActionIrGbnf,
  buildPyAutoGuiSafeGbnf,
  canonicalJson,
  computeBhattacharyyaCoverageReward,
  computeCoordinateDrift,
  computeGaussianPointReward,
  computePusMetric,
  computeRoiCrop,
  computeVpiReward,
  createLedger,
  demonstrateCancellationBug,
  diffTraces,
  emitDialect,
  evaluateAction,
  fromCanonicalCoords,
  generateSandboxBundle,
  internvlDynamicTiles,
  mapFineToFull,
  parseDialect,
  sha256Hex,
  simulatePrefixCache,
  solveAffineCalibration,
  tinyIconDifficultyWeight,
  toCanonicalCoords,
  toSarif,
  unpadLetterbox,
  validateActionIr,
  validateLedgerSchema,
  verifyLedger,
} from "../src/index.js";

test("Geometry helpers: 2-Pass RoI zoom, InternVL tiles, AnyRes unpad, OLS affine solver", () => {
  const roi = computeRoiCrop({ coarseX: 1900, coarseY: 40, screenWidth: 1920, screenHeight: 1080, cropSize: 512 });
  assert.equal(roi.x2, 1920);
  assert.equal(roi.y1, 0);
  assert.equal(roi.width, 512);
  const full = mapFineToFull({ fineX: 256, fineY: 256, crop: roi });
  assert.equal(full.x, 1408 + 256);

  const tiles = internvlDynamicTiles({ width: 1920, height: 1080, maxTiles: 12 });
  assert.ok(tiles.tiles >= 2 && tiles.tiles <= 12);

  const unpad = unpadLetterbox({ x: 512, y: 512, srcWidth: 1920, srcHeight: 1080, targetWidth: 1024, targetHeight: 1024 });
  assert.ok(Math.abs(unpad.x - 960) <= 1);
  assert.ok(Math.abs(unpad.y - 540) <= 1);

  // Known affine transform: observed = (expected - 12) / 1.05 -> solver recovers expected with <0.5px RMSE
  const expectedPts = [
    { x: 64, y: 64 },
    { x: 1856, y: 64 },
    { x: 960, y: 540 },
    { x: 64, y: 1016 },
    { x: 1856, y: 1016 },
  ];
  const observedPts = expectedPts.map((p) => ({ x: (p.x - 12) / 1.05, y: (p.y + 8) / 1.02 }));
  const fit = solveAffineCalibration(expectedPts, observedPts);
  assert.ok(fit.rmsePx < 0.05);
  const recovered = fit.apply(observedPts[2].x, observedPts[2].y);
  assert.equal(recovered.x, 960);
  assert.equal(recovered.y, 540);
});

test("Retina 2x HiDPI and factor 28 vs 32 drift math matches physical-to-logical scaling", () => {
  const drift = computeCoordinateDrift({
    x: 1390,
    y: 136,
    screen: { width: 1920, height: 1080 },
    dpiScale: 2,
    factor: 28,
  });
  assert.equal(drift.calibrated.errorPx, 0);
  assert.ok(drift.missingDpiScale.errorPx > 1000);
  assert.ok(drift.naiveSmartResize.errorPx > 300);
  assert.ok(drift.factor28vs32Mismatch.errorPx > 0);
});

test("Bidirectional dialect parser & compiler + Draft 2020-12 schema check", () => {
  const samples = [
    ["ui-tars-1.5", "Thought: hit save\nAction: click(start_box='(658,364)')"],
    ["opencua-pyautogui", "# hit save\npyautogui.click(960, 540)"],
    ["qwen3-norm-1000", '<tool_call>\n{"name":"computer_use","arguments":{"action":"left_click","coordinate":[500,500]}}\n</tool_call>'],
    ["qwen25-smart-px", '{"name":"computer_use","arguments":{"action":"left_click","coordinate":[658,364]}}'],
    ["holo-norm-01", '<think>click center</think>{"action":"click","x":0.5000,"y":0.5000}'],
    ["agent-s", 'agent.click("Submit", x=960, y=540)'],
  ];

  for (const [dialect, raw] of samples) {
    const ir = parseDialect(raw, { dialect, screen: { width: 1920, height: 1080 }, dpiScale: 1 });
    assert.equal(validateActionIr(ir).valid, true, dialect);
    assert.ok(ir.coords, `Expected coords for ${dialect}`);
    assert.ok(Math.abs(ir.coords.x - 960) <= 3);
    assert.ok(Math.abs(ir.coords.y - 540) <= 3);
  }

  const canon2x = toCanonicalCoords({ x: 658, y: 364, dialect: "ui-tars-1.5", screen: { width: 1920, height: 1080 }, dpiScale: 2 });
  assert.equal(canon2x.physicalFramebuffer.width, 3840);
  assert.ok(Math.abs(canon2x.x - 960) <= 3);

  const back = fromCanonicalCoords({ x: 960, y: 540, targetDialect: "qwen3-norm-1000" });
  assert.equal(back.x, 500);
  assert.equal(back.y, 500);

  const wayland = emitDialect({ action: "type", coords: { x: 400, y: 300 }, text: "café_🚀" }, "wayland-ydotool");
  assert.match(wayland, /wl-copy/);
});

test("Constrained decoding GBNF removes bash when allowBash=false and whitelists PyAutoGUI", () => {
  const safeGbnf = buildActionIrGbnf({ screenW: 1920, screenH: 1080, allowBash: false });
  assert.doesNotMatch(safeGbnf, /"\\"bash\\""/);
  const taintedOff = buildActionIrGbnf({ screenW: 1920, screenH: 1080, allowBash: true });
  assert.match(taintedOff, /"\\"bash\\""/);

  const pyGbnf = buildPyAutoGuiSafeGbnf({ screenW: 1920, screenH: 1080 });
  assert.match(pyGbnf, /pyautogui\./);
  assert.doesNotMatch(pyGbnf, /__import__|eval/);
});

test("Pure-JS SHA-256 + .cuatrace v2 Merkle ledger + causal diff", () => {
  const msg = '{"a":1,"b":"hello deskseam"}';
  assert.equal(sha256Hex(msg), crypto.createHash("sha256").update(msg).digest("hex"));
  assert.equal(canonicalJson({ b: 2, a: { d: 4, c: 3 } }), '{"a":{"c":3,"d":4},"b":2}');

  let ledgerA = createLedger({ sessionId: "test-sec", model: "UI-Mate-27B" });
  const irA = { action: "click", coords: { x: 960, y: 540 }, text: "AKIAIOSFODNN7EXAMPLE", thought: "login" };
  const evA = evaluateAction({ ir: irA, scene: JSON.parse(JSON.stringify(DESKTOP_SCENARIOS[3])) });
  ledgerA = appendLedgerStep(ledgerA, { stepIndex: 0, dialect: "opencua-pyautogui", ir: irA, evaluation: evA });

  assert.equal(ledgerA.entries[0].ir.text, "[REDACTED:SECRET]");
  assert.equal(ledgerA.entries[0].patchHash, null);
  assert.equal(ledgerA.entries[0].toctouVerified, false);
  assert.equal(validateLedgerSchema(ledgerA).valid, true);
  assert.equal(verifyLedger(ledgerA).valid, true);

  let ledgerB = createLedger({ sessionId: "test-sec", model: "UI-Mate-27B" });
  const irB = { action: "click", coords: { x: 910, y: 540 }, text: null, thought: "drift" };
  const evB = evaluateAction({ ir: irB, scene: JSON.parse(JSON.stringify(DESKTOP_SCENARIOS[4])) });
  ledgerB = appendLedgerStep(ledgerB, { stepIndex: 0, dialect: "qwen3-norm-1000", ir: irB, evaluation: evB });

  const diff = diffTraces(ledgerA, ledgerB);
  assert.equal(diff.identical, false);
  assert.equal(diff.firstDivergenceStep, 0);
  assert.ok(diff.divergences[0].coordDriftPx === 50);

  const sarif = toSarif(evA, "secret-test");
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.version, "0.3.0");
});

test("GUI-G2 Gaussian + Bhattacharyya, post-std GRPO difficulty invariant, RadixAttention, and host-safe sandbox", () => {
  const box = { x1: 900, y1: 500, x2: 924, y2: 524 };
  const gCenter = computeGaussianPointReward({ x: 912, y: 512, gtBbox: box });
  const gEdge = computeGaussianPointReward({ x: 924, y: 524, gtBbox: box });
  assert.equal(gCenter.reward, 1.0);
  assert.ok(gEdge.reward > 0.3 && gEdge.reward < 1.0);

  const bExact = computeBhattacharyyaCoverageReward({ predBbox: box, gtBbox: box });
  assert.equal(bExact.reward, 1.0);

  const demo = demonstrateCancellationBug([1.1, 0.2, 0.1, 0.1], 1.8);
  assert.deepEqual(demo.baselineGrpo, demo.buggyPreStdGrpo);
  assert.notDeepEqual(demo.baselineGrpo, demo.fixedPostStdGrpo);

  assert.ok(tinyIconDifficultyWeight({ gtBbox: box, imgW: 1920, imgH: 1080 }) > 1.0);
  assert.equal(computeVpiReward({ isVpiAttack: false, isHardBenign: true, action: "not_found" }).total, -0.75);
  assert.equal(computePusMetric({ utilityRate: 0.9, attackBlockRate: 1.0, falseRefusalRate: 0.0 }), 0.9);

  const sim = simulatePrefixCache({ turns: 30, epochStride: 4 });
  assert.ok(sim.epochOverallHitPct > sim.slidingOverallHitPct);
  assert.ok(sim.epochOverallHitPct > 70);

  const bundle = generateSandboxBundle({ cloudTarget: "local", modelId: "ui-mate-27b" });
  const nftFile = bundle.files.find((f) => f.filename === "nftables-host.conf");
  assert.ok(nftFile);
  assert.doesNotMatch(nftFile.content, /flush ruleset/);
  assert.match(nftFile.content, /table inet deskseam_egress/);
  assert.match(nftFile.content, /100\.64\.0\.0\/10/);
});
