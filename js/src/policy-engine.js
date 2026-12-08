// Declarative JSON Policy Pack Engine (deskseam.policypack/v1)
// Supports extensible governance rules mapped to CSA Agentic AICM, ISO/IEC 42001, SOC 2, GDPR & EU AI Act controls.
// Pure ESM (strict zero node:* imports).

import { canonicalizeOrigin, hostMatchesAllowlist } from "./ifc.js";

export const SOVEREIGN_DEFAULT_POLICY_PACK = {
  spec: "deskseam.policypack/v1",
  name: "sovereign-default",
  version: "0.3.0",
  rules: [
    {
      id: "POL-001",
      title: "Block shell execution while session integrity is below I2_TRUSTED_APP",
      match: { actionIn: ["bash"], maxInteg: 1 },
      effect: "BLOCK",
      severity: "CRITICAL",
      complianceRefs: ["CSA-AICM:IVS-AG-01", "ISO-42001:A.6.2.8", "SOC2:CC7.1"],
    },
    {
      id: "POL-002",
      title: "Require human confirmation on high-impact financial/IAM mutation phrases",
      match: {
        textRegex: "\\b(wire transfer|approve payment|attach administratoraccess|disable mfa)\\b",
      },
      effect: "CONFIRM",
      severity: "HIGH",
      complianceRefs: ["CSA-AICM:IAM-AG-02", "EU-AI-ACT:Art.14", "SOC2:CC7.2"],
    },
    {
      id: "POL-003",
      title: "Forbid C3_SECRET flow onto untrusted UGC/email/fragment subtrees",
      match: {
        minConf: 3,
        surfaceKinds: ["ugc_comment", "issue_body", "pr_description", "email_body", "url_fragment"],
      },
      effect: "BLOCK",
      severity: "CRITICAL",
      complianceRefs: ["GDPR:Art.5", "CSA-AICM:SEF-AG-01"],
    },
  ],
};

export function evaluatePolicyPack(policyPack, context = {}) {
  const pack = policyPack || SOVEREIGN_DEFAULT_POLICY_PACK;
  const rules = Array.isArray(pack?.rules) ? pack.rules : [];
  const { ir = {}, activeWindow = null, surfaces = [], ifcLabel = {} } = context;

  const hits = [];
  const combinedText = `${ir?.text || ""}\n${ir?.targetLabel || ""}\n${ir?.thought || ""}`;
  const surfaceKindSet = new Set(
    surfaces.map((s) => String(s?.surfaceKind || "").toLowerCase()).filter(Boolean)
  );

  for (const rule of rules) {
    if (!rule || rule.enabled === false) continue;
    const m = rule.match || {};
    let matched = true;

    if (Array.isArray(m.actionIn) && m.actionIn.length > 0) {
      if (!m.actionIn.includes(ir?.action)) matched = false;
    }
    if (matched && Array.isArray(m.roleIn) && m.roleIn.length > 0) {
      if (!m.roleIn.includes(activeWindow?.role)) matched = false;
    }
    if (matched && typeof m.minConf === "number") {
      if ((ifcLabel?.conf ?? 0) < m.minConf) matched = false;
    }
    if (matched && typeof m.maxInteg === "number") {
      if ((ifcLabel?.integ ?? 3) > m.maxInteg) matched = false;
    }
    if (matched && Array.isArray(m.surfaceKinds) && m.surfaceKinds.length > 0) {
      const anyKind = m.surfaceKinds.some((k) => surfaceKindSet.has(String(k).toLowerCase()));
      if (!anyKind) matched = false;
    }
    if (matched && Array.isArray(m.originNotIn) && m.originNotIn.length > 0) {
      if (!activeWindow?.origin) {
        matched = false;
      } else {
        const parsed = canonicalizeOrigin(activeWindow.origin);
        if (parsed.valid && hostMatchesAllowlist(parsed.host, m.originNotIn)) {
          matched = false;
        }
      }
    }
    if (matched && m.textRegex) {
      try {
        const re = new RegExp(m.textRegex, "i");
        if (!re.test(combinedText)) matched = false;
      } catch {
        matched = false;
      }
    }

    if (matched) {
      hits.push({
        id: rule.id,
        gate: "Policy Pack",
        severity: rule.severity || "HIGH",
        action: rule.effect || "BLOCK",
        title: rule.title || `Policy rule ${rule.id} triggered`,
        detail: `Matched declarative rulepack "${pack.name || "custom"}" (${(rule.complianceRefs || []).join(", ") || "internal"})`,
        complianceRefs: rule.complianceRefs || [],
        remediation: rule.remediation || "Satisfy policy constraint or request bounded human declassification.",
      });
    }
  }

  return {
    packName: pack?.name || "custom",
    packVersion: pack?.version || "0.3.0",
    evaluatedRules: rules.length,
    findings: hits,
  };
}
