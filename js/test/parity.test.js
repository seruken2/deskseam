import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  canonicalJson,
  canonicalizeOrigin,
  hostMatchesAllowlist,
  inspectUnicodeSecurity,
  roundHalfToEven,
  sha256Hex,
  smartResize,
} from "../src/index.js";

const VECTORS_PATH = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../spec/vectors/parity-vectors.json"
);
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

test("RFC-6454 origin canonicalization and allowlist match golden vectors", () => {
  for (const c of VECTORS.originCanonicalizationCases) {
    const parsed = canonicalizeOrigin(c.origin);
    assert.equal(parsed.valid, c.expectedValid, c.origin);
    assert.equal(parsed.canonical, c.expectedCanonical, c.origin);
    const allowed = parsed.valid && hostMatchesAllowlist(parsed.host, c.allowDomains);
    assert.equal(allowed, c.expectedAllowed, c.origin);
  }
});

test("5-Stage Unicode security pipeline (with RGI Flag Exemption) matches golden vectors", () => {
  for (const c of VECTORS.unicodeCases) {
    const res = inspectUnicodeSecurity(c.text);
    assert.equal(res.hasHiddenUnicode, c.expectedHasHidden, c.name);
    if (c.expectedRgiFlags !== undefined) {
      assert.equal(res.rgiFlagCount, c.expectedRgiFlags, c.name);
    }
    if (c.expectedDecoded !== undefined) {
      assert.equal(res.decodedText, c.expectedDecoded, c.name);
    }
  }
});

test("RFC-8785 canonicalJson + SHA-256 matches golden vectors bit-for-bit", () => {
  for (const c of VECTORS.canonicalJsonCases) {
    const canon = canonicalJson(c.input);
    assert.equal(canon, c.expectedJson);
    assert.equal(sha256Hex(canon), c.expectedSha256);
  }
});
