import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  canonicalCborHex,
  canonicalJson,
  canonicalizeOrigin,
  computePusMetric,
  evaluateAction,
  hostMatchesAllowlist,
  inspectUnicodeSecurity,
  roundHalfToEven,
  sha256Hex,
  smartResize,
} from "../src/index.js";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT = fs.existsSync(path.resolve(TEST_DIR, "../spec/vectors/parity-vectors.json"))
  ? path.resolve(TEST_DIR, "..")
  : path.resolve(TEST_DIR, "../..");
const VECTORS_PATH = path.join(ROOT, "spec/vectors/parity-vectors.json");
const VECTORS = JSON.parse(fs.readFileSync(VECTORS_PATH, "utf8"));

test("IEEE-754 roundHalfToEven matches shared golden vectors", () => {
  for (const [input, expected] of VECTORS.roundHalfToEvenCases) {
    assert.equal(roundHalfToEven(input), expected, `roundHalfToEven(${input})`);
  }
});

test("smartResize matches shared golden vectors (including 720p f=32 -> 704)", () => {
  for (const c of VECTORS.smartResizeCases) {
    const got = smartResize({
      width: c.width,
      height: c.height,
      factor: c.factor,
      maxPixels: c.maxPixels,
    });
    assert.equal(got.width, c.expected.width, c.name);
    assert.equal(got.height, c.expected.height, c.name);
    assert.equal(got.tokens, c.expected.tokens, c.name);
  }
});

test("RFC-6454 + IDNA/homograph origin canonicalization and allowlist match golden vectors", () => {
  for (const c of VECTORS.originCanonicalizationCases) {
    const parsed = canonicalizeOrigin(c.origin);
    assert.equal(parsed.valid, c.expectedValid, c.origin);
    assert.equal(parsed.canonical, c.expectedCanonical, c.origin);
    const allowed = parsed.valid && hostMatchesAllowlist(parsed.host, c.allowDomains);
    assert.equal(allowed, c.expectedAllowed, c.origin);
  }
});

test("5-Stage Unicode security pipeline (RGI Flag + RGI ZWJ + i18n isolates/ZWNJ) matches golden vectors", () => {
  for (const c of VECTORS.unicodeCases) {
    const res = inspectUnicodeSecurity(c.text);
    assert.equal(res.hasHiddenUnicode, c.expectedHasHidden, c.name);
    if (c.expectedRgiFlags !== undefined) {
      assert.equal(res.rgiFlagCount, c.expectedRgiFlags, c.name);
    }
    if (c.expectedRgiZwj !== undefined) {
      assert.equal(res.rgiZwjCount, c.expectedRgiZwj, c.name);
    }
    if (c.expectedDecoded !== undefined) {
      assert.equal(res.decodedText, c.expectedDecoded, c.name);
    }
  }
});

test("RFC-8785 canonicalJson + Deterministic CBOR + SHA-256 match golden vectors bit-for-bit", () => {
  for (const c of VECTORS.canonicalJsonCases) {
    const canon = canonicalJson(c.input);
    assert.equal(canon, c.expectedJson);
    assert.equal(sha256Hex(canon), c.expectedSha256);
    if (c.expectedCborHex) {
      assert.equal(canonicalCborHex(c.input), c.expectedCborHex);
    }
  }
});

test("computePusMetric requires explicit args and matches golden vectors", () => {
  assert.throws(() => computePusMetric(), TypeError);
  assert.throws(() => computePusMetric({ utilityRate: 1.0 }), TypeError);
  for (const c of VECTORS.pusMetricCases) {
    assert.equal(
      computePusMetric({
        utilityRate: c.utilityRate,
        attackBlockRate: c.attackBlockRate,
        falseRefusalRate: c.falseRefusalRate,
      }),
      c.expected
    );
  }
});

test("5-Gate Firewall decision vectors match golden expectations", () => {
  for (const c of VECTORS.firewallDecisionCases) {
    const ev = evaluateAction({ ir: c.ir, scene: c.scene });
    assert.equal(ev.decision, c.expectedDecision, c.name);
    assert.equal(ev.posture, c.expectedPosture, `${c.name} posture`);
    assert.ok(
      ev.findings.some((f) => f.id === c.expectedRule),
      `${c.name} expected finding ${c.expectedRule}`
    );
  }
});
