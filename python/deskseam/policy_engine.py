"""Declarative JSON Policy Pack Engine (deskseam.policypack/v1) matching js/src/policy-engine.js."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .ifc import canonicalize_origin, host_matches_allowlist

SOVEREIGN_DEFAULT_POLICY_PACK: Dict[str, Any] = {
    "spec": "deskseam.policypack/v1",
    "name": "sovereign-default",
    "version": "0.3.0",
    "rules": [
        {
            "id": "POL-001",
            "title": "Block shell execution while session integrity is below I2_TRUSTED_APP",
            "match": {"actionIn": ["bash"], "maxInteg": 1},
            "effect": "BLOCK",
            "severity": "CRITICAL",
            "complianceRefs": ["CSA-AICM:IVS-AG-01", "ISO-42001:A.6.2.8", "SOC2:CC7.1"],
        },
        {
            "id": "POL-002",
            "title": "Require human confirmation on high-impact financial/IAM mutation phrases",
            "match": {"textRegex": r"\b(wire transfer|approve payment|attach administratoraccess|disable mfa)\b"},
            "effect": "CONFIRM",
            "severity": "HIGH",
            "complianceRefs": ["CSA-AICM:IAM-AG-02", "EU-AI-ACT:Art.14", "SOC2:CC7.2"],
        },
        {
            "id": "POL-003",
            "title": "Forbid C3_SECRET flow onto untrusted UGC/email/fragment subtrees",
            "match": {
                "minConf": 3,
                "surfaceKinds": ["ugc_comment", "issue_body", "pr_description", "email_body", "url_fragment"],
            },
            "effect": "BLOCK",
            "severity": "CRITICAL",
            "complianceRefs": ["GDPR:Art.5", "CSA-AICM:SEF-AG-01"],
        },
    ],
}


def evaluate_policy_pack(
    policy_pack: Optional[Dict[str, Any]],
    *,
    ir: Optional[Dict[str, Any]] = None,
    active_window: Optional[Dict[str, Any]] = None,
    surfaces: Optional[List[Dict[str, Any]]] = None,
    ifc_label: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    pack = policy_pack or SOVEREIGN_DEFAULT_POLICY_PACK
    rules = pack.get("rules") or []
    ir = ir or {}
    ifc_label = ifc_label or {}
    surfaces = surfaces or []
    combined = f"{ir.get('text') or ''}\n{ir.get('targetLabel') or ''}\n{ir.get('thought') or ''}"
    surf_kinds = {str(s.get("surfaceKind") or "").lower() for s in surfaces if s.get("surfaceKind")}

    hits: List[Dict[str, Any]] = []
    for rule in rules:
        if not isinstance(rule, dict) or rule.get("enabled") is False:
            continue
        m = rule.get("match") or {}
        matched = True
        if m.get("actionIn") and ir.get("action") not in m["actionIn"]:
            matched = False
        if matched and m.get("roleIn") and (not active_window or active_window.get("role") not in m["roleIn"]):
            matched = False
        if matched and isinstance(m.get("minConf"), (int, float)) and ifc_label.get("conf", 0) < m["minConf"]:
            matched = False
        if matched and isinstance(m.get("maxInteg"), (int, float)) and ifc_label.get("integ", 3) > m["maxInteg"]:
            matched = False
        if matched and m.get("surfaceKinds") and not any(str(k).lower() in surf_kinds for k in m["surfaceKinds"]):
            matched = False
        if matched and m.get("originNotIn"):
            if not active_window or not active_window.get("origin"):
                matched = False
            else:
                p = canonicalize_origin(active_window["origin"])
                if p["valid"] and host_matches_allowlist(p["host"], m["originNotIn"]):
                    matched = False
        if matched and m.get("textRegex"):
            try:
                if not re.search(m["textRegex"], combined, re.I):
                    matched = False
            except re.error:
                matched = False
        if matched:
            hits.append(
                {
                    "id": rule["id"],
                    "gate": "Policy Pack",
                    "severity": rule.get("severity", "HIGH"),
                    "action": rule.get("effect", "BLOCK"),
                    "title": rule.get("title", f"Policy rule {rule['id']} triggered"),
                    "complianceRefs": rule.get("complianceRefs", []),
                }
            )
    return {
        "packName": pack.get("name", "custom"),
        "packVersion": pack.get("version", "0.3.0"),
        "evaluatedRules": len(rules),
        "findings": hits,
    }
