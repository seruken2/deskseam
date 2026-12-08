// Dual-Channel Secret-Blind Credential Broker, Anti-Unmasking Guard, and Exact Vault Scrubber
// Pure ESM (strict zero node:* imports).

import { canonicalizeOrigin } from "./ifc.js";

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

export function detectRawSecrets(text = "") {
  const str = String(text || "");
  const hits = [];
  for (const pat of SECRET_REGEXES) {
    pat.re.lastIndex = 0;
    if (pat.re.test(str)) {
      pat.re.lastIndex = 0;
      hits.push(pat.label);
    }
  }
  return hits;
}

export function exactVaultScrub(val, vaultSecrets = []) {
  const knownSecrets = (Array.isArray(vaultSecrets) ? vaultSecrets : Object.values(vaultSecrets || {}))
    .map((s) => String(s || ""))
    .filter((s) => s.length >= 6);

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
    // Also check anti-unmasking guard if a vault injection occurred previously in session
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

  const parsedActive = canonicalizeOrigin(activeWindow?.origin || "");
  const parsedExpected = canonicalizeOrigin(binding.origin || "");
  const originOk =
    parsedActive.valid &&
    parsedExpected.valid &&
    parsedActive.canonical === parsedExpected.canonical;

  const roleOk = targetElem?.role === (binding.allowedRole || "password_text");
  const unmaskConflict =
    coords &&
    scene.unmaskToggleBbox &&
    pointInBbox(coords.x, coords.y, scene.unmaskToggleBbox, jitterMarginPx);

  if (!originOk || !roleOk || unmaskConflict) {
    return {
      requested: true,
      allowed: false,
      alias,
      reason: unmaskConflict
        ? "Coordinates hit password reveal toggle halo during Secret-Blind injection"
        : `RFC-6454 origin ("${parsedActive.canonical || activeWindow?.origin || "none"}" vs "${parsedExpected.canonical || binding.origin}") or field role ("${targetElem?.role || "unknown"}") failed verification`,
      brokerAction: null,
    };
  }

  return {
    requested: true,
    allowed: true,
    alias,
    reason: null,
    brokerAction: {
      mode: "SECRET_BLIND_HOST_INJECT",
      alias,
      verifiedOrigin: parsedActive.canonical,
      verifiedFieldRole: targetElem.role,
      redactedFromScreenshot: true,
      antiUnmaskProtected: true,
    },
  };
}
