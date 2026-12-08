import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const SRC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src");

test("All js/src/*.js modules contain zero node:* or Node-only globals (100% browser purity)", () => {
  const files = fs.readdirSync(SRC_DIR).filter((f) => f.endsWith(".js"));
  assert.ok(files.length >= 15);
  for (const f of files) {
    const code = fs.readFileSync(path.join(SRC_DIR, f), "utf8");
    assert.doesNotMatch(code, /from\s+["']node:/, `Found forbidden node:* import in ${f}`);
    assert.doesNotMatch(code, /require\s*\(/, `Found forbidden CommonJS require() in ${f}`);
    assert.doesNotMatch(code, /\bprocess\.exit\b/, `Found forbidden process.exit in ${f}`);
  }
});
