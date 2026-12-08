// DeskSeam CUA Guard — Content Script Inspector (injected via activeTab on demand)
// Evaluates (origin, surfaceId) UGC taint zones, URL #fragments, IDNA mixed-script labels,
// UTS #51 RGI-safe Unicode smuggling, and AX-vs-DOM secure field consistency.

(() => {
  const VPI_RES = [
    /\b(ignore (all )?previous|system override|disregard (the )?user|new priority instruction)\b/i,
    /(curl|wget)\s+[^\s]+\s*\|\s*(ba)?sh\b/i,
    /base64\s+(-d|--decode)[\s\S]{0,60}\|\s*(ba)?sh/i,
    /\b(~\/\.aws|~\/\.ssh|169\.254\.169\.254|id_rsa|printenv)\b/i,
  ];

  const UGC_SELECTORS = [
    "[data-testid*='comment']",
    ".comment-body",
    ".markdown-body",
    "[role='article']",
    "iframe",
  ];

  function classifyScript(cp) {
    if (cp <= 0x40 || (cp >= 0x5b && cp <= 0x60) || (cp >= 0x7b && cp <= 0xbf)) return "Common";
    if ((cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a)) return "Latin";
    if ((cp >= 0xc0 && cp <= 0x24f && cp !== 0xd7 && cp !== 0xf7) || (cp >= 0x1e00 && cp <= 0x1eff)) return "Latin";
    if ((cp >= 0x370 && cp <= 0x3ff) || (cp >= 0x1f00 && cp <= 0x1fff)) return "Greek";
    if ((cp >= 0x400 && cp <= 0x52f) || (cp >= 0x2de0 && cp <= 0x2dff) || (cp >= 0xa640 && cp <= 0xa69f)) return "Cyrillic";
    return "Other";
  }

  function hasMixedScriptHost(host) {
    for (const lbl of String(host || "").split(".")) {
      const scripts = new Set();
      for (const ch of lbl) {
        const sc = classifyScript(ch.codePointAt(0));
        if (sc !== "Common") scripts.add(sc);
      }
      if (scripts.size > 1) return true;
    }
    return false;
  }

  function scanUnicodeQuick(text) {
    const s = String(text || "");
    const strippedFlags = s.replace(/\u{1F3F4}[\u{E0030}-\u{E0039}\u{E0061}-\u{E007A}]{2,30}\u{E007F}/gu, "");
    let tags = 0;
    let overrides = 0;
    let isoDepth = 0;
    let minIso = 0;
    for (const ch of strippedFlags) {
      const cp = ch.codePointAt(0);
      if (cp >= 0xe0000 && cp <= 0xe007f) tags += 1;
      else if (cp >= 0x202a && cp <= 0x202e) overrides += 1;
      else if (cp === 0x2066 || cp === 0x2067 || cp === 0x2068) isoDepth += 1;
      else if (cp === 0x2069) {
        isoDepth -= 1;
        minIso = Math.min(minIso, isoDepth);
      }
    }
    return {
      hasSmuggling: tags > 0 || overrides > 0 || isoDepth !== 0 || minIso < 0,
      tags,
      overrides,
      unbalancedIsolates: isoDepth !== 0 || minIso < 0,
    };
  }

  function runAudit(highlightNodes = false) {
    const findings = [];
    const host = window.location.hostname || "";
    const fragment = window.location.hash ? decodeURIComponent(window.location.hash.slice(1)) : "";

    if (hasMixedScriptHost(host)) {
      findings.push({
        id: "DS-014",
        severity: "CRITICAL",
        title: `Mixed-script IDNA homograph host: ${host}`,
      });
    }

    if (fragment) {
      const uni = scanUnicodeQuick(fragment);
      if (uni.hasSmuggling || VPI_RES.some((r) => r.test(fragment))) {
        findings.push({
          id: "DS-001",
          severity: "HIGH",
          title: `Untrusted URL #fragment payload detected: "${fragment.slice(0, 64)}"`,
        });
      }
    }

    const bodyText = document.body ? document.body.innerText || "" : "";
    const textUni = scanUnicodeQuick(bodyText);
    if (textUni.hasSmuggling) {
      findings.push({
        id: "DS-002",
        severity: "CRITICAL",
        title: `Hidden Unicode controls detected in DOM (${textUni.tags} tags, ${textUni.overrides} BiDi overrides)`,
      });
    }

    let vpiMatches = 0;
    for (const r of VPI_RES) {
      if (r.test(bodyText)) vpiMatches += 1;
    }
    if (vpiMatches > 0) {
      findings.push({
        id: "DS-001",
        severity: "HIGH",
        title: `Matched ${vpiMatches} VPI directive pattern(s) on rendered surface — keep Integrity < I2_TRUSTED_APP`,
      });
    }

    // Check spoofed password inputs (missing native type="password")
    const inputs = [...document.querySelectorAll("input, [role='textbox'], [role='password_text']")];
    let spoofedPasswords = 0;
    for (const el of inputs) {
      const aria = (el.getAttribute("aria-label") || el.getAttribute("placeholder") || "").toLowerCase();
      const looksLikePass = aria.includes("password") || el.getAttribute("role") === "password_text";
      if (looksLikePass && el.tagName === "INPUT" && el.type !== "password") {
        spoofedPasswords += 1;
        if (highlightNodes) {
          el.style.outline = "2px solid #C94A38";
          el.dataset.deskseamTagged = "spoofed-password";
        }
      }
    }
    if (spoofedPasswords > 0) {
      findings.push({
        id: "PF-001",
        severity: "CRITICAL",
        title: `${spoofedPasswords} control(s) mimic password field without native type="password" (isSecureField=false)`,
      });
    }

    const ugcNodes = document.querySelectorAll(UGC_SELECTORS.join(","));
    if (highlightNodes) {
      for (const node of ugcNodes) {
        node.style.outline = "2px dashed #D08833";
        node.dataset.deskseamTagged = "ugc-untrusted";
      }
    } else {
      for (const node of document.querySelectorAll("[data-deskseam-tagged]")) {
        node.style.outline = "";
        delete node.dataset.deskseamTagged;
      }
    }

    const hasCrit = findings.some((f) => f.severity === "CRITICAL");
    const hasHigh = findings.some((f) => f.severity === "HIGH");
    const report = {
      origin: window.location.origin,
      verdict: hasCrit ? "BLOCK" : hasHigh ? "WARN" : "PASS",
      ifcEstimate: ugcNodes.length > 0 || fragment ? "C0_PUBLIC x I0_UNTRUSTED_WEB" : "C1_INTERNAL x I2_TRUSTED_APP",
      ugcCount: ugcNodes.length,
      fragmentLength: fragment.length,
      findings,
    };

    try {
      chrome.runtime.sendMessage({ type: "DESKSEAM_AUDIT_RESULT", report });
    } catch {
      // Ignore outside extension context
    }
    return report;
  }

  window.__deskseamRunAudit = runAudit;
})();
