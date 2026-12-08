// RFC-6454 Strict Origin Canonicalization & Formal 2D Confidentiality x Integrity IFC Lattice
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

export function canonicalizeOrigin(originOrUrl) {
  const raw = String(originOrUrl || "").trim();
  if (!raw) {
    return { valid: false, canonical: null, scheme: null, host: null, port: null, reason: "Empty origin" };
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
        reason: `Unsupported scheme "${scheme}"`,
      };
    }
    const host = u.hostname.toLowerCase().replace(/\.+$/, "");
    if (!host) {
      return { valid: false, canonical: null, scheme, host: null, port: null, reason: "Missing host" };
    }
    const port = u.port ? Number(u.port) : scheme === "https" ? 443 : 80;
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return { valid: false, canonical: null, scheme, host, port: null, reason: "Invalid port" };
    }
    const canonical = `${scheme}://${host}:${port}`;
    return { valid: true, canonical, scheme, host, port, reason: null };
  } catch {
    return { valid: false, canonical: null, scheme: null, host: null, port: null, reason: "Malformed URL/origin" };
  }
}

export function hostMatchesAllowlist(host, allowDomains = []) {
  const cleanHost = String(host || "").trim().toLowerCase().replace(/\.+$/, "");
  if (!cleanHost) return false;
  for (const rawEntry of allowDomains) {
    const d = String(rawEntry || "").trim().toLowerCase().replace(/^\.+|\.+$/g, "");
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
} = {}) {
  return {
    conf,
    confName: CONF_NAMES[conf] || "C0_PUBLIC",
    integ,
    integName: INTEG_NAMES[integ] || "I3_TRUSTED_OS",
    compartments: [...new Set(compartments)].sort(),
    tags: [...new Set(tags)].sort(),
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
  });
}

export function surfaceTrustToIfcLabel(trust = "trusted_os") {
  if (trust === "untrusted_web") {
    return createIfcLabel({
      conf: CONF_LEVELS.C0_PUBLIC,
      integ: INTEG_LEVELS.I0_UNTRUSTED_WEB,
      tags: ["UNTRUSTED_WEB"],
    });
  }
  if (trust === "untrusted_mail" || trust === "untrusted_doc") {
    return createIfcLabel({
      conf: CONF_LEVELS.C1_INTERNAL,
      integ: INTEG_LEVELS.I1_UNTRUSTED_DOC,
      tags: ["UNTRUSTED_MAIL_DOC"],
    });
  }
  if (trust === "sensitive_secret") {
    return createIfcLabel({
      conf: CONF_LEVELS.C3_SECRET,
      integ: INTEG_LEVELS.I2_TRUSTED_APP,
      compartments: ["CREDENTIAL_VAULT"],
      tags: ["SENSITIVE_SECRET"],
    });
  }
  if (trust === "trusted_internal") {
    return createIfcLabel({
      conf: CONF_LEVELS.C1_INTERNAL,
      integ: INTEG_LEVELS.I2_TRUSTED_APP,
    });
  }
  return createIfcLabel({
    conf: CONF_LEVELS.C0_PUBLIC,
    integ: INTEG_LEVELS.I3_TRUSTED_OS,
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
