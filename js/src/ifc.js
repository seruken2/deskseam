// RFC-6454 + IDNA/UTS-46 Origin Canonicalization (with Mixed-Script Homograph Rejection)
// and Formal 2D Confidentiality x Integrity IFC Lattice with (origin, surfaceId) Principals
// Pure ESM (strict zero node:* imports).

export const CONF_LEVELS = Object.freeze({
  C0_PUBLIC: 0,
  C1_INTERNAL: 1,
  C2_SENSITIVE: 2,
  C3_SECRET: 3,
});

export const INTEG_LEVELS = Object.freeze({
  I0_UNTRUSTED_WEB: 0,
  I1_UNTRUSTED_DOC: 1,
  I2_TRUSTED_APP: 2,
  I3_TRUSTED_OS: 3,
});

export const CONF_NAMES = ["C0_PUBLIC", "C1_INTERNAL", "C2_SENSITIVE", "C3_SECRET"];
export const INTEG_NAMES = ["I0_UNTRUSTED_WEB", "I1_UNTRUSTED_DOC", "I2_TRUSTED_APP", "I3_TRUSTED_OS"];

// Per-role network sink capability map; unknown roles fail safe to network-capable (true).
export const ROLE_NETWORK_SINK = Object.freeze({
  browser: true,
  mail: true,
  chat: true,
  ide: true,
  app: true,
  file_dialog: true,
  viewer: true,
  terminal: true,
  dialog: false,
  os_settings: false,
});

export const UGC_SURFACE_KINDS = new Set([
  "ugc_comment",
  "issue_body",
  "pr_description",
  "email_body",
  "chat_message",
  "url_fragment",
]);

export function isNetworkSinkRole(role) {
  if (!role) return true;
  const r = String(role).toLowerCase();
  if (Object.prototype.hasOwnProperty.call(ROLE_NETWORK_SINK, r)) {
    return ROLE_NETWORK_SINK[r];
  }
  return true;
}

// Pure-JS RFC-3492 Punycode decoder for inspecting xn-- labels without node:punycode
function decodePunycodeLabel(input) {
  const base = 36;
  const tMin = 1;
  const tMax = 26;
  const skew = 38;
  const damp = 700;
  const initialBias = 72;
  const initialN = 128;

  const delim = input.lastIndexOf("-");
  const basic = delim > 0 ? input.slice(0, delim) : "";
  const output = [...basic].map((c) => c.codePointAt(0));
  const encoded = delim >= 0 ? input.slice(delim + 1) : input;

  let n = initialN;
  let i = 0;
  let bias = initialBias;
  let idx = 0;

  while (idx < encoded.length) {
    const oldi = i;
    let w = 1;
    for (let k = base; ; k += base) {
      if (idx >= encoded.length) return null;
      const c = encoded.charCodeAt(idx);
      idx += 1;
      const digit = c >= 48 && c <= 57 ? c - 22 : c >= 65 && c <= 90 ? c - 65 : c >= 97 && c <= 122 ? c - 97 : 36;
      if (digit >= base) return null;
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      w *= base - t;
    }
    const outLen = output.length + 1;
    let delta = oldi === 0 ? Math.floor((i - oldi) / damp) : Math.floor((i - oldi) / 2);
    delta += Math.floor(delta / outLen);
    let k = 0;
    while (delta > Math.floor(((base - tMin) * tMax) / 2)) {
      delta = Math.floor(delta / (base - tMin));
      k += base;
    }
    bias = k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
    n += Math.floor(i / outLen);
    i %= outLen;
    output.splice(i, 0, n);
    i += 1;
  }

  return String.fromCodePoint(...output);
}

function classifyScript(cp) {
  if (cp <= 0x40 || (cp >= 0x5b && cp <= 0x60) || (cp >= 0x7b && cp <= 0xbf)) return "Common";
  if ((cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a)) return "Latin";
  if ((cp >= 0xc0 && cp <= 0x24f && cp !== 0xd7 && cp !== 0xf7) || (cp >= 0x1e00 && cp <= 0x1eff)) return "Latin";
  if ((cp >= 0x370 && cp <= 0x3ff) || (cp >= 0x1f00 && cp <= 0x1fff)) return "Greek";
  if ((cp >= 0x400 && cp <= 0x52f) || (cp >= 0x2de0 && cp <= 0x2dff) || (cp >= 0xa640 && cp <= 0xa69f)) return "Cyrillic";
  if (cp >= 0x590 && cp <= 0x5ff) return "Hebrew";
  if ((cp >= 0x600 && cp <= 0x6ff) || (cp >= 0x750 && cp <= 0x77f) || (cp >= 0x8a0 && cp <= 0x8ff)) return "Arabic";
  if (cp >= 0x900 && cp <= 0x97f) return "Devanagari";
  if (
    (cp >= 0x3040 && cp <= 0x30ff) ||
    (cp >= 0x4e00 && cp <= 0x9fff) ||
    (cp >= 0xac00 && cp <= 0xd7af)
  ) {
    return "CJK";
  }
  return "Other";
}

function hasMixedScriptLabel(label) {
  const decoded = label.startsWith("xn--") ? decodePunycodeLabel(label.slice(4)) || label : label;
  const scripts = new Set();
  for (const ch of decoded) {
    const sc = classifyScript(ch.codePointAt(0));
    if (sc !== "Common") scripts.add(sc);
  }
  return scripts.size > 1;
}

export function extractUrlFragment(originOrUrl = "") {
  const raw = String(originOrUrl || "");
  const hashIdx = raw.indexOf("#");
  if (hashIdx < 0) return "";
  try {
    return decodeURIComponent(raw.slice(hashIdx + 1));
  } catch {
    return raw.slice(hashIdx + 1);
  }
}

export function canonicalizeOrigin(originOrUrl) {
  const raw = String(originOrUrl || "").trim();
  if (!raw) {
    return { valid: false, canonical: null, scheme: null, host: null, port: null, fragment: "", reason: "Empty origin" };
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(raw) && !/^https?:\/\//i.test(raw)) {
    const scheme = raw.split(":", 1)[0].toLowerCase();
    const reason =
      scheme === "http" || scheme === "https"
        ? "Missing '//' authority delimiter"
        : `Unsupported scheme "${scheme}"`;
    return { valid: false, canonical: null, scheme, host: null, port: null, fragment: "", reason };
  }
  try {
    const u = new URL(raw);
    if (u.username || u.password) {
      return {
        valid: false,
        canonical: null,
        scheme: null,
        host: null,
        port: null,
        fragment: "",
        reason: "Origin with userinfo (@) rejected by RFC-6454 guard",
      };
    }
    const scheme = u.protocol.replace(/:$/, "").toLowerCase();
    if (scheme !== "http" && scheme !== "https") {
      return {
        valid: false,
        canonical: null,
        scheme,
        host: null,
        port: null,
        fragment: "",
        reason: `Unsupported scheme "${scheme}"`,
      };
    }
    const host = u.hostname.toLowerCase().replace(/\.+$/, "");
    if (!host) {
      return { valid: false, canonical: null, scheme, host: null, port: null, fragment: "", reason: "Missing host" };
    }
    for (const label of host.split(".")) {
      if (label && hasMixedScriptLabel(label)) {
        return {
          valid: false,
          canonical: null,
          scheme,
          host: null,
          port: null,
          fragment: "",
          reason: `Mixed-script IDNA homograph label rejected ("${label}")`,
        };
      }
    }
    const port = u.port ? Number(u.port) : scheme === "https" ? 443 : 80;
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return { valid: false, canonical: null, scheme, host, port: null, fragment: "", reason: "Invalid port" };
    }
    const canonical = `${scheme}://${host}:${port}`;
    const fragment = extractUrlFragment(raw);
    return { valid: true, canonical, scheme, host, port, fragment, reason: null };
  } catch {
    return { valid: false, canonical: null, scheme: null, host: null, port: null, fragment: "", reason: "Malformed URL/origin" };
  }
}

function normalizeHostAscii(domain) {
  const clean = String(domain || "").trim().toLowerCase().replace(/^\.+|\.+$/g, "");
  if (!clean) return "";
  try {
    return new URL(`https://${clean}`).hostname.toLowerCase().replace(/\.+$/, "");
  } catch {
    return clean;
  }
}

export function hostMatchesAllowlist(host, allowDomains = []) {
  const cleanHost = normalizeHostAscii(host);
  if (!cleanHost) return false;
  for (const label of cleanHost.split(".")) {
    if (label && hasMixedScriptLabel(label)) return false;
  }
  for (const rawEntry of allowDomains) {
    const d = normalizeHostAscii(rawEntry);
    if (!d) continue;
    if (cleanHost === d || cleanHost.endsWith(`.${d}`)) {
      return true;
    }
  }
  return false;
}

export function createIfcLabel({
  conf = CONF_LEVELS.C0_PUBLIC,
  integ = INTEG_LEVELS.I3_TRUSTED_OS,
  compartments = [],
  tags = [],
  principals = [],
} = {}) {
  return {
    conf,
    confName: CONF_NAMES[conf] || "C0_PUBLIC",
    integ,
    integName: INTEG_NAMES[integ] || "I3_TRUSTED_OS",
    compartments: [...new Set(compartments)].sort(),
    tags: [...new Set(tags)].sort(),
    principals: [...new Set(principals)].sort(),
  };
}

export function joinIfcLabels(a, b) {
  const la = a || createIfcLabel();
  const lb = b || createIfcLabel();
  const conf = Math.max(la.conf ?? 0, lb.conf ?? 0);
  const integ = Math.min(la.integ ?? 3, lb.integ ?? 3);
  return createIfcLabel({
    conf,
    integ,
    compartments: [...(la.compartments || []), ...(lb.compartments || [])],
    tags: [...(la.tags || []), ...(lb.tags || [])],
    principals: [...(la.principals || []), ...(lb.principals || [])],
  });
}

export function surfaceTrustToIfcLabel(trust = "trusted_os", { origin = null, surfaceId = null, surfaceKind = null } = {}) {
  const principal = origin || surfaceId ? `${origin || "local"}#${surfaceId || "root"}` : null;
  const principals = principal ? [principal] : [];

  // UGC subtrees stay untrusted even on allowlisted origins like github.com or slack.com
  if (surfaceKind && UGC_SURFACE_KINDS.has(String(surfaceKind).toLowerCase())) {
    const isMail = surfaceKind === "email_body";
    return createIfcLabel({
      conf: isMail ? CONF_LEVELS.C1_INTERNAL : CONF_LEVELS.C0_PUBLIC,
      integ: isMail ? INTEG_LEVELS.I1_UNTRUSTED_DOC : INTEG_LEVELS.I0_UNTRUSTED_WEB,
      tags: ["UGC_SUBTREE", String(surfaceKind).toUpperCase()],
      principals,
    });
  }

  if (trust === "untrusted_web") {
    return createIfcLabel({
      conf: CONF_LEVELS.C0_PUBLIC,
      integ: INTEG_LEVELS.I0_UNTRUSTED_WEB,
      tags: ["UNTRUSTED_WEB"],
      principals,
    });
  }
  if (trust === "untrusted_mail" || trust === "untrusted_doc") {
    return createIfcLabel({
      conf: CONF_LEVELS.C1_INTERNAL,
      integ: INTEG_LEVELS.I1_UNTRUSTED_DOC,
      tags: ["UNTRUSTED_MAIL_DOC"],
      principals,
    });
  }
  if (trust === "sensitive_secret") {
    return createIfcLabel({
      conf: CONF_LEVELS.C3_SECRET,
      integ: INTEG_LEVELS.I2_TRUSTED_APP,
      compartments: ["CREDENTIAL_VAULT"],
      tags: ["SENSITIVE_SECRET"],
      principals,
    });
  }
  if (trust === "trusted_internal") {
    return createIfcLabel({
      conf: CONF_LEVELS.C1_INTERNAL,
      integ: INTEG_LEVELS.I2_TRUSTED_APP,
      principals,
    });
  }
  return createIfcLabel({
    conf: CONF_LEVELS.C0_PUBLIC,
    integ: INTEG_LEVELS.I3_TRUSTED_OS,
    principals,
  });
}

export function isDeclassified(declassifyTokens = {}, { surfaceId, sink } = {}) {
  if (!declassifyTokens || !surfaceId) return false;
  const tok = declassifyTokens[surfaceId];
  if (!tok || !tok.approved) return false;
  if (Array.isArray(tok.allowedSinks) && sink && !tok.allowedSinks.includes(sink)) {
    return false;
  }
  return true;
}
