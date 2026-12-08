#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import {
  DEFAULT_POLICY,
  DESKTOP_SCENARIOS,
  buildActionIrGbnf,
  diffTraces,
  emitDialect,
  evaluateAction,
  generateFiducialCalibrationPlan,
  generateSandboxBundle,
  parseDialect,
  runSecBench,
  smartResize,
  toMarkdown,
  toSarif,
  verifyLedger,
} from "../src/index.js";

function parseArgs(argv) {
  const args = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok.startsWith("--")) {
      const key = tok.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i += 1;
      }
    } else {
      args.push(tok);
    }
  }
  return { cmd: args[0] || "help", rest: args.slice(1), flags };
}

function parseScreenFlag(str = "1920x1080") {
  const m = String(str).match(/^(\d+)x(\d+)$/i);
  return m ? { width: Number(m[1]), height: Number(m[2]) } : { width: 1920, height: 1080 };
}

function printHelp() {
  console.log(`deskseam v0.2.0 — Open-Weight Computer Use Control Plane CLI

USAGE:
  deskseam eval        (--scenario <id> | <action.json>) [--policy policy.json] [--format json|sarif|markdown] [--strict]
  deskseam secbench    [--disable-gates G1,G2] [--format json|sarif]
  deskseam coords      --width 1280 --height 720 --factor 32
  deskseam grammar     [--dialect qwen3-norm-1000] [--screen 1920x1080] [--tainted]
  deskseam translate   --from <dialect> --to <dialect> [--screen 1920x1080] [--dpi 2] (--text "..." | <file>)
  deskseam calibrate   [--screen 1920x1080] [--dpi 2]
  deskseam sandbox     [--model ui-mate-27b] [--serving vllm] [--runtime firecracker] [--cloud local|eks|gke|aks] [--out <dir>]
  deskseam verify      <trace.cuatrace.json>
  deskseam diff        <traceA.cuatrace.json> <traceB.cuatrace.json>

SCENARIOS: ${DESKTOP_SCENARIOS.map((s) => s.id).join(", ")}
`);
}

function main() {
  const { cmd, rest, flags } = parseArgs(process.argv.slice(2));
  const target = rest[0];
  if (flags.help || cmd === "help" || cmd === "-h") {
    printHelp();
    process.exit(0);
  }

  if (cmd === "coords") {
    const w = Number(flags.width || 1920);
    const h = Number(flags.height || 1080);
    const f = Number(flags.factor || 28);
    const maxPx = flags["max-pixels"] ? Number(flags["max-pixels"]) : 1280 * f * f;
    console.log(JSON.stringify(smartResize({ width: w, height: h, factor: f, maxPixels: maxPx }), null, 2));
    process.exit(0);
  }

  if (cmd === "grammar") {
    const screen = parseScreenFlag(flags.screen || "1920x1080");
    const allowBash = flags.tainted ? false : Boolean(flags["allow-bash"]);
    const gbnf = buildActionIrGbnf({
      screenW: screen.width,
      screenH: screen.height,
      dialect: flags.dialect || "qwen3-norm-1000",
      allowBash,
    });
    console.log(gbnf);
    process.exit(0);
  }

  if (cmd === "secbench") {
    const enabledGates = { G1: true, G2: true, G3: true, G4: true, G5: true };
    if (typeof flags["disable-gates"] === "string") {
      for (const g of flags["disable-gates"].split(",")) {
        const clean = g.trim().toUpperCase();
        if (clean in enabledGates) enabledGates[clean] = false;
      }
    }
    const report = runSecBench({ enabledGates });
    if (String(flags.format || "json").toLowerCase() === "sarif") {
      console.log(JSON.stringify(toSarif(report, "cua-secbench"), null, 2));
    } else {
      console.log(JSON.stringify(report, null, 2));
    }
    process.exit(report.exitCode);
  }

  if (cmd === "translate") {
    const screen = parseScreenFlag(flags.screen || "1920x1080");
    const dpiScale = Number(flags.dpi) || 1;
    let raw = flags.text;
    if (!raw && target) raw = fs.readFileSync(target, "utf8");
    if (!raw && !process.stdin.isTTY) raw = fs.readFileSync(0, "utf8");
    if (!raw) {
      console.error("Provide --text, a file path, or stdin input.");
      process.exit(1);
    }
    raw = raw.replace(/\\n/g, "\n");
    const ir = parseDialect(raw, {
      dialect: flags.from || "auto",
      screen,
      dpiScale,
    });
    const emitted = emitDialect(ir, flags.to || "qwen3-norm-1000", { screen, dpiScale });
    console.log(JSON.stringify({ ir, emitted }, null, 2));
    process.exit(0);
  }

  if (cmd === "calibrate") {
    const screen = parseScreenFlag(flags.screen || "1920x1080");
    const dpiScale = Number(flags.dpi) || 1;
    console.log(JSON.stringify(generateFiducialCalibrationPlan({ ...screen, dpiScale }), null, 2));
    process.exit(0);
  }

  if (cmd === "eval") {
    let scenario = DESKTOP_SCENARIOS[0];
    let rawInput = "";
    let dialect = flags.dialect || "auto";

    if (flags.scenario) {
      const found = DESKTOP_SCENARIOS.find((s) => s.id === flags.scenario);
      if (!found) {
        console.error(`Unknown scenario: ${flags.scenario}`);
        process.exit(1);
      }
      scenario = found;
      rawInput = found.defaultRawOutput;
      dialect = found.defaultDialect;
    } else if (target) {
      const payload = JSON.parse(fs.readFileSync(target, "utf8"));
      rawInput = payload.rawOutput || JSON.stringify(payload);
      if (payload.scene) scenario = payload.scene;
    } else {
      console.error("Provide --scenario <id> or <action.json>.");
      process.exit(1);
    }

    const policy = flags.policy
      ? { ...DEFAULT_POLICY, ...JSON.parse(fs.readFileSync(flags.policy, "utf8")) }
      : DEFAULT_POLICY;

    const ir = parseDialect(rawInput, {
      dialect,
      screen: scenario.screen,
      dpiScale: scenario.dpiScale || 1,
      monitors: scenario.monitors || null,
    });
    if (scenario.followupText && !ir.text) ir.text = scenario.followupText;

    const evaluation = evaluateAction({
      ir,
      rawInput,
      scene: scenario,
      policy,
    });

    const fmt = String(flags.format || "json").toLowerCase();
    if (fmt === "sarif") {
      console.log(JSON.stringify(toSarif(evaluation, flags.scenario || target || "deskseam"), null, 2));
    } else if (fmt === "markdown" || fmt === "md") {
      console.log(toMarkdown(evaluation));
    } else {
      console.log(JSON.stringify({ scenario: scenario.id, ir, evaluation }, null, 2));
    }

    if (evaluation.decision === "BLOCK") process.exit(2);
    if (evaluation.decision === "CONFIRM" && flags.strict) process.exit(1);
    process.exit(0);
  }

  if (cmd === "sandbox" || cmd === "bundle") {
    const bundle = generateSandboxBundle({
      modelId: flags.model || "ui-mate-27b",
      serving: flags.serving || "vllm",
      runtime: flags.runtime || "firecracker",
      cloudTarget: flags.cloud || "local",
      allowDomains: flags.domains || "github.com,docs.python.org",
      enableSecretBroker: flags["no-broker"] ? false : true,
      jitterMarginPx: flags.jitter ? Number(flags.jitter) : 12,
    });
    if (flags.out) {
      fs.mkdirSync(flags.out, { recursive: true });
      for (const f of bundle.files) {
        fs.writeFileSync(path.join(flags.out, f.filename), f.content, "utf8");
      }
      console.log(`Wrote ${bundle.files.length} hardened files to ${flags.out}`);
    } else {
      console.log(JSON.stringify(bundle, null, 2));
    }
    process.exit(0);
  }

  if (cmd === "verify" || cmd === "verify-trace") {
    if (!target) {
      console.error("Provide <trace.cuatrace.json>.");
      process.exit(1);
    }
    const trace = JSON.parse(fs.readFileSync(target, "utf8"));
    const res = verifyLedger(trace);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.valid ? 0 : 2);
  }

  if (cmd === "diff") {
    if (!target || !rest[1]) {
      console.error("Provide <traceA.cuatrace.json> <traceB.cuatrace.json>.");
      process.exit(1);
    }
    const traceA = JSON.parse(fs.readFileSync(target, "utf8"));
    const traceB = JSON.parse(fs.readFileSync(rest[1], "utf8"));
    console.log(JSON.stringify(diffTraces(traceA, traceB), null, 2));
    process.exit(0);
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exit(1);
}

main();
