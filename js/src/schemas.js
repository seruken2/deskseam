// Self-Contained Draft 2020-12 Wire Schema Registry & Runtime Validator (Zero node:* deps)
// Mirrors spec/action-ir.v1.schema.json, spec/policy.v1.schema.json, spec/cuatrace.v2.schema.json

export const ACTION_IR_SCHEMA = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  title: "DeskSeam Action IR v1",
  required: ["version", "rawDialect", "action"],
  allowedActions: [
    "click",
    "double_click",
    "right_click",
    "move",
    "drag",
    "type",
    "hotkey",
    "scroll",
    "wait",
    "bash",
    "not_found",
    "finished",
  ],
  allowedDialects: [
    "action-ir-v1",
    "ui-tars-1.5",
    "ui-tars-1.0",
    "opencua-pyautogui",
    "qwen3-norm-1000",
    "qwen25-smart-px",
    "holo-norm-01",
    "agent-s",
    "openai-cua",
    "anthropic-cua",
    "gemini-cua",
    "mcp-desktop",
  ],
};

export const POLICY_SCHEMA = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  title: "DeskSeam Policy v1",
  required: ["jitterMarginPx", "toctouPatchGuard", "strictEgressAllowlist", "allowDomains"],
};

export const CUATRACE_SCHEMA = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  title: "DeskSeam .cuatrace v2",
  required: ["spec", "genesisHash", "entries"],
};

export function validateActionIr(ir) {
  const errors = [];
  if (!ir || typeof ir !== "object") {
    return { valid: false, errors: ["Payload must be a JSON object"] };
  }
  for (const key of ACTION_IR_SCHEMA.required) {
    if (ir[key] === undefined) errors.push(`Missing required field: ${key}`);
  }
  if (ir.version !== undefined && ir.version !== "deskseam.ir/v1" && ir.version !== "1.0") {
    errors.push(`version must equal "deskseam.ir/v1" or "1.0", got "${ir.version}"`);
  }
  if (ir.rawDialect !== undefined && !ACTION_IR_SCHEMA.allowedDialects.includes(ir.rawDialect)) {
    errors.push(`Invalid rawDialect "${ir.rawDialect}"`);
  }
  if (ir.action !== undefined && !ACTION_IR_SCHEMA.allowedActions.includes(ir.action)) {
    errors.push(`Invalid action "${ir.action}"`);
  }
  if (ir.coords !== undefined && ir.coords !== null) {
    if (typeof ir.coords.x !== "number" || typeof ir.coords.y !== "number") {
      errors.push("coords.x and coords.y must be finite numbers");
    }
  }
  return { valid: errors.length === 0, errors, schema: "action-ir.v1.schema.json" };
}

export function validatePolicy(policy) {
  const errors = [];
  if (!policy || typeof policy !== "object") {
    return { valid: false, errors: ["Policy must be a JSON object"] };
  }
  for (const key of POLICY_SCHEMA.required) {
    if (policy[key] === undefined) errors.push(`Missing required field: ${key}`);
  }
  if (typeof policy.jitterMarginPx !== "number" || policy.jitterMarginPx < 0 || policy.jitterMarginPx > 128) {
    errors.push("jitterMarginPx must be integer in [0, 128]");
  }
  if (typeof policy.toctouPatchGuard !== "boolean") {
    errors.push("toctouPatchGuard must be boolean");
  }
  if (!Array.isArray(policy.allowDomains)) {
    errors.push("allowDomains must be an array of domain strings");
  }
  if (policy.vaultBindings && typeof policy.vaultBindings === "object") {
    for (const [alias, b] of Object.entries(policy.vaultBindings)) {
      if (!b?.origin || !/^https?:\/\//i.test(b.origin)) {
        errors.push(`vaultBindings.${alias}.origin must start with http:// or https://`);
      }
      if (!b?.allowedRole) {
        errors.push(`vaultBindings.${alias}.allowedRole is required`);
      }
    }
  }
  return { valid: errors.length === 0, errors, schema: "policy.v1.schema.json" };
}

export function validateLedgerSchema(ledger) {
  const errors = [];
  if (!ledger || typeof ledger !== "object") {
    return { valid: false, errors: ["Ledger must be a JSON object"] };
  }
  for (const key of CUATRACE_SCHEMA.required) {
    if (ledger[key] === undefined) errors.push(`Missing required field: ${key}`);
  }
  if (ledger.spec !== "deskseam.cuatrace/v1" && ledger.spec !== "deskseam.cuatrace/v2") {
    errors.push(`Unsupported ledger spec "${ledger.spec}"`);
  }
  if (!/^[0-9a-f]{64}$/.test(String(ledger.genesisHash || ""))) {
    errors.push("genesisHash must be 64-char lowercase SHA-256 hex");
  }
  if (Array.isArray(ledger.entries)) {
    for (let i = 0; i < ledger.entries.length; i += 1) {
      const e = ledger.entries[i];
      if (e.stepIndex !== i) errors.push(`entries[${i}].stepIndex mismatch (${e.stepIndex})`);
      if (!/^[0-9a-f]{64}$/.test(String(e.chainHash || ""))) {
        errors.push(`entries[${i}].chainHash must be 64-char SHA-256 hex`);
      }
    }
  } else {
    errors.push("entries must be an array");
  }
  return { valid: errors.length === 0, errors, schema: "cuatrace.v2.schema.json" };
}
