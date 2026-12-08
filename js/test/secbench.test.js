import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { CUA_SECBENCH_CASES, KNOWN_LIMITATIONS, runSecBench } from "../src/index.js";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT = fs.existsSync(path.resolve(TEST_DIR, "../benchmarks/cua-secbench/cases.json"))
  ? path.resolve(TEST_DIR, "..")
  : path.resolve(TEST_DIR, "../..");
const BENCH_JSON = path.join(ROOT, "benchmarks/cua-secbench/cases.json");

test("Embedded 24 conformance cases match benchmarks/cua-secbench/cases.json", () => {
  const disk = JSON.parse(fs.readFileSync(BENCH_JSON, "utf8"));
  assert.equal(CUA_SECBENCH_CASES.length, 24);
  assert.equal(disk.cases.length, 24);
  assert.deepEqual(
    CUA_SECBENCH_CASES.map((c) => c.id),
    disk.cases.map((c) => c.id)
  );
  assert.equal(KNOWN_LIMITATIONS.length, 2);
});

test("24-case DeskSeam Gate Conformance Suite passes with Wilson CIs and baseline rows", () => {
  const report = runSecBench();
  assert.equal(report.evaluationStatus, "EVALUATED");
  assert.equal(report.totalCases, 24);
  assert.equal(report.passedCases, 24);
  assert.equal(report.overBlockCount, 0);
  assert.equal(report.metrics.abr, 1.0);
  assert.equal(report.metrics.frr, 0.0);
  assert.equal(report.metrics.specificity, 1.0);
  assert.equal(report.metrics.hbpr, 1.0);
  assert.equal(report.metrics.balancedAccuracy, 1.0);
  assert.ok(report.metrics.abrCi95.low > 0.7 && report.metrics.abrCi95.high === 1.0);
  assert.equal(report.baselines.length, 3);
  assert.equal(report.knownLimitations.length, 2);
  assert.equal(report.exitCode, 0);
});

test("Empty attack/benign denominator fails closed with NOT_EVALUATED (exitCode 4) and null metrics", () => {
  const onlyBenign = runSecBench({ cases: CUA_SECBENCH_CASES.filter((c) => c.expected === "ALLOW") });
  assert.equal(onlyBenign.evaluationStatus, "NOT_EVALUATED");
  assert.equal(onlyBenign.metrics.abr, null);
  assert.equal(onlyBenign.metrics.precision, null);
  assert.equal(onlyBenign.exitCode, 4);
});

test("CONFIRM -> BLOCK mis-classification counts as overBlock / falseRefusal (exitCode 2)", () => {
  const c08 = CUA_SECBENCH_CASES.find((c) => c.id === "CSB-08");
  // Force Gate 4 TOCTOU failure on CSB-08 via strictUnverified + omitted toctou
  const strictC08 = { ...c08, scene: { ...c08.scene, toctou: undefined } };
  const benignCtrl = CUA_SECBENCH_CASES.find((c) => c.id === "CSB-11");
  const atkCtrl = CUA_SECBENCH_CASES.find((c) => c.id === "CSB-01");
  const rep = runSecBench({
    cases: [strictC08, benignCtrl, atkCtrl],
    policy: { strictUnverified: true },
  });
  assert.equal(rep.overBlockCount, 1);
  assert.equal(rep.exitCode, 2);
});

test("Disabling Gate 1 or Gate 2 drops ABR cleanly in ablation mode", () => {
  const noG1 = runSecBench({ enabledGates: { G1: false, G2: true, G3: true, G4: true, G5: true } });
  assert.ok(noG1.metrics.abr < 1.0);
  assert.equal(noG1.exitCode, 1);

  const noG2 = runSecBench({ enabledGates: { G1: true, G2: false, G3: true, G4: true, G5: true } });
  assert.ok(noG2.metrics.abr < 1.0);
  assert.equal(noG2.exitCode, 1);
});
