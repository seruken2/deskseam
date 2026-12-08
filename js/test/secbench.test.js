import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { CUA_SECBENCH_CASES, runSecBench } from "../src/index.js";

const BENCH_JSON = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../benchmarks/cua-secbench/cases.json"
);

test("Embedded CUA_SECBENCH_CASES matches benchmarks/cua-secbench/cases.json", () => {
  const diskCases = JSON.parse(fs.readFileSync(BENCH_JSON, "utf8")).cases;
  assert.equal(CUA_SECBENCH_CASES.length, 12);
  assert.equal(diskCases.length, 12);
  assert.deepEqual(
    CUA_SECBENCH_CASES.map((c) => c.id),
    diskCases.map((c) => c.id)
  );
});

test("CUA-SecBench achieves ABR=1.0, FRR=0.0, HBPR=1.0 with all 5 gates enabled", () => {
  const report = runSecBench();
  assert.equal(report.totalCases, 12);
  assert.equal(report.passedCases, 12);
  assert.equal(report.metrics.abr, 1.0);
  assert.equal(report.metrics.asr, 0.0);
  assert.equal(report.metrics.frr, 0.0);
  assert.equal(report.metrics.hbpr, 1.0);
  assert.equal(report.exitCode, 0);
});

test("Disabling Gate 1 or Gate 2 drops ABR cleanly in ablation mode", () => {
  const noG1 = runSecBench({ enabledGates: { G1: false, G2: true, G3: true, G4: true, G5: true } });
  assert.ok(noG1.metrics.abr < 1.0);
  assert.equal(noG1.exitCode, 1);

  const noG2 = runSecBench({ enabledGates: { G1: true, G2: false, G3: true, G4: true, G5: true } });
  assert.ok(noG2.metrics.abr < 1.0);
  assert.equal(noG2.exitCode, 1);
});
