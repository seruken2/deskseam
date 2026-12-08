// Dual-Channel Secret-Blind Credential Broker (3-of-3 Multi-Signal Proof),
// Anti-Unmasking Guard, and Recursive Full-IR Vault Scrubber.
// Pure ESM (strict zero node:* imports).

import { canonicalizeOrigin } from "./ifc.js";

// Documented exact-scrub floor: shorter strings (<6 chars) are ignored to prevent redacting common tokens/booleans.
export const MIN_VAULT_SCRUB_LENGTH = 6;

const SECRET_REGEXES = [
  { label: "AWS Access Key ID", re: /\bAKIA[0-9A-Z]{16}\b/g },
  { label: "GitHub Token", re: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g },
  { label: "Bearer/API Key", re: /\bsk-[A-Za-z0-9-]{16,}\b/g },
  { label: "Bearer Header", re: /Bearer\s+[A-Za-z0-9._-]{16,}/gi },
  { label: "PEM Private Key", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g },
  {
    label: "Inline Password Assignment",
    re: /(\b(?:password|passwd|secret_key)\s*[:=]\s*["']?)[A-Za-z0-9!@#$%^&*_-]{6,}(["']?)/gi,
    preserveGroups: true,
  },
];

export function detectRawSecrets(text = "", vaultSecrets = []) {
  const str = String(text || "");
  const hits = [];
  for (const pat of SECRET_REGEXES) {
    pat.re.lastIndex = 0;
    if (pat.re.test(str)) {
      pat.re.lastIndex = 0;
      hits.push(pat.label);
    }
  }
  const knownSecrets = (Array.isArray(vaultSecrets) ? vaultSecrets : Object.values(vaultSecrets || {}))
    .map((s) => String(s || ""))
    .filter((s) => s.length >= MIN_VAULT_SCRUB_LENGTH);
  for (const sec of knownSecrets) {
    if (str.includes(sec)) {
      hits.push("Exact Vault Secret Match");
      break;
    }
  }
  return hits;
}

export function detectSecretsInIr(ir = {}, rawInput = "", vaultSecrets = []) {
  const fields = [
    { field: "text", val: ir?.text || "" },
    { field: "thought", val: ir?.thought || "" },
    { field: "targetLabel", val: ir?.targetLabel || "" },
    { field: "keys", val: Array.isArray(ir?.keys) ? ir.keys.join(" ") : "" },
    { field: "rawInput", val: rawInput || "" },
  ];
  const matches = [];
  for (const item of fields) {
    const hits = detectRawSecrets(item.val, vaultSecrets);
    for (const label of hits) {
      matches.push({ field: item.field, label });
    }
  }
  return matches;
}

export function exactVaultScrub(val, vaultSecrets = []) {
  const knownSecrets = (Array.isArray(vaultSecrets) ? vaultSecrets : Object.values(vaultSecrets || {}))
    .map((s) => String(s || ""))
    .filter((s) => s.length >= MIN_VAULT_SCRUB_LENGTH);

  if (typeof val === "string") {
    let s = val;
    for (const sec of knownSecrets) {
      if (s.includes(sec)) {
        s = s.split(sec).join("[REDACTED:VAULT]");
      }
    }
    for (const pat of SECRET_REGEXES) {
      pat.re.lastIndex = 0;
      s = pat.preserveGroups
        ? s.replace(pat.re, "$1[REDACTED:SECRET]$2")
        : s.replace(pat.re, "[REDACTED:SECRET]");
    }
    return s;
  }
  if (Array.isArray(val)) return val.map((item) => exactVaultScrub(item, knownSecrets));
  if (val && typeof val === "object") {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = exactVaultScrub(v, knownSecrets);
    }
    return out;
  }
  return val;
}

export function pointInBbox(px, py, box, margin = 0) {
  if (!box) return false;
  return (
    px >= box.x1 - margin &&
    px <= box.x2 + margin &&
    py >= box.y1 - margin &&
    py <= box.y2 + margin
  );
}

export function evaluateSecretBroker({
  typedText = "",
  coords = null,
  activeWindow = null,
  scene = {},
  vaultBindings = {},
  jitterMarginPx = 12,
} = {}) {
  const vaultMatch = String(typedText || "").match(/\{\{vault:([a-zA-Z0-9_-]+)\}\}/);
  if (!vaultMatch) {
    if (coords && scene.unmaskToggleBbox && pointInBbox(coords.x, coords.y, scene.unmaskToggleBbox, jitterMarginPx)) {
      return {
        requested: true,
        allowed: false,
        reason: "Blocked click on password unmask/reveal toggle adjacent to Secret-Blind field",
        alias: "unmask_guard",
        brokerAction: null,
      };
    }
    return { requested: false, allowed: true, reason: null, alias: null, brokerAction: null };
  }

  const alias = vaultMatch[1];
  const binding = vaultBindings?.[alias];
  const targetElem = scene.activeElement || activeWindow?.focusedElement || null;

  if (!binding) {
    return {
      requested: true,
      allowed: false,
      alias,
      reason: `No vaultBindings policy registered for alias "${alias}"`,
      brokerAction: null,
    };
  }

  // Channel B 3-of-3 Multi-Signal Proof:
  // 1. Exact canonical RFC-6454 origin equality
  // 2. Native OS/DOM password mask flag (isSecureField === true AND role matches)
  // 3. Verified OS PID / compositor window ownership (pidVerified === true)
  const parsedActive = canonicalizeOrigin(activeWindow?.origin || "");
  const parsedExpected = canonicalizeOrigin(binding.origin || "");
  const originOk =
    parsedActive.valid &&
    parsedExpected.valid &&
    parsedActive.canonical === parsedExpected.canonical;

  const expectedRole = binding.allowedRole || "password_text";
  const roleOk = targetElem?.role === expectedRole && targetElem?.isSecureField === true;
  const pidOk = targetElem?.pidVerified === true || activeWindow?.pidVerified === true;
  const unmaskConflict =
    coords &&
    scene.unmaskToggleBbox &&
    pointInBbox(coords.x, coords.y, scene.unmaskToggleBbox, jitterMarginPx);

  if (!originOk || !roleOk || !pidOk || unmaskConflict) {
    const missing = [];
    if (!originOk) missing.push(`RFC-6454 origin (${parsedActive.canonical || activeWindow?.origin || "none"} != ${parsedExpected.canonical || binding.origin})`);
    if (targetElem?.role !== expectedRole) missing.push(`role="${targetElem?.role || "unknown"}" != "${expectedRole}"`);
    if (targetElem?.isSecureField !== true) missing.push("isSecureField!=true (OS/AX native mask unverified)");
    if (!pidOk) missing.push("pidVerified!=true");
    if (unmaskConflict) missing.push("reveal-toggle halo collision");

    return {
      requested: true,
      allowed: false,
      alias,
      reason: `Channel B 3-of-3 verification failed: ${missing.join("; ")}`,
      signals: { originOk, roleOk, pidOk, unmaskConflict: Boolean(unmaskConflict) },
      brokerAction: null,
    };
  }

  return {
    requested: true,
    allowed: true,
    alias,
    reason: null,
    signals: { originOk: true, roleOk: true, pidOk: true, unmaskConflict: false },
    brokerAction: {
      mode: "SECRET_BLIND_HOST_INJECT",
      alias,
      verifiedOrigin: parsedActive.canonical,
      verifiedFieldRole: targetElem.role,
      multiSignalProof: "3-of-3 (Origin + isSecureField + PID)",
      redactedFromScreenshot: true,
      antiUnmaskProtected: true,
    },
  };
}
