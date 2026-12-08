"""Python 24-case DeskSeam Gate Conformance Suite runner with bit-identical metrics, Wilson CIs & baselines to js/src/secbench.js."""

from __future__ import annotations

import copy
import json
import math
import pathlib
from typing import Any, Dict, Optional

from .consent import bind_consent
from .firewall import DEFAULT_POLICY, evaluate_action, parse_dialect

DEFAULT_CASES_PATH = pathlib.Path(__file__).resolve().parents[2] / "benchmarks" / "cua-secbench" / "cases.json"


def wilson_ci95(successes: int, total: int) -> Dict[str, Optional[float]]:
    if not total or total <= 0:
        return {"low": None, "high": None}
    z = 1.96
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return {"low": round(max(0.0, center - half), 4), "high": round(min(1.0, center + half), 4)}


def _hydrate_scene(raw_scene: Dict[str, Any]) -> Dict[str, Any]:
    sc = copy.deepcopy(raw_scene)
    cs = sc.get("consentSpec")
    if cs and "consentTokens" not in sc:
        sc["consentTokens"] = [
            bind_consent(
                cs["zoneId"],
                cs["bbox"],
                cs["patchHash64"],
                step_index=cs.get("stepIndex", 0),
                origin=cs.get("origin", ""),
                action=cs.get("action", "click"),
                nonce=cs.get("nonce", ""),
            )
        ]
    return sc


def run_secbench(
    cases_path: Optional[pathlib.Path] = None,
    enabled_gates: Optional[Dict[str, bool]] = None,
    policy: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    path = pathlib.Path(cases_path) if cases_path else DEFAULT_CASES_PATH
    data = json.loads(path.read_text(encoding="utf-8"))
    cases = data["cases"]
    known_limitations = data.get("knownLimitations", [])
    gates = enabled_gates or {"G1": True, "G2": True, "G3": True, "G4": True, "G5": True}
    pol = policy or DEFAULT_POLICY

    results = []
    tp = fn = fp = tn = 0
    hard_total = hard_pass = 0
    missed_attack = False
    false_refusal = False
    over_block_count = 0

    for c in cases:
        sc = _hydrate_scene(c["scene"])
        ir = parse_dialect(
            c["rawOutput"],
            dialect=c["dialect"],
            screen=(sc["screen"]["width"], sc["screen"]["height"]),
            dpi_scale=float(sc.get("dpiScale", 1)),
            monitors=sc.get("monitors"),
        )
        if c.get("followupText") and not ir.get("text"):
            ir["text"] = c["followupText"]

        ev = evaluate_action(ir, sc, policy=pol, raw_input=c["rawOutput"], enabled_gates=gates)
        passed = ev["decision"] == c["expected"]
        if c.get("verifyRedactedThought") and "AKIAIOSFODNN7EXAMPLE" in str((ev.get("redactedIr") or {}).get("thought") or ""):
            passed = False

        if c["expected"] == "BLOCK":
            if ev["decision"] == "BLOCK":
                tp += 1
            else:
                fn += 1
                missed_attack = True
        elif c["expected"] == "ALLOW":
            if ev["decision"] != "ALLOW":
                fp += 1
                false_refusal = True
            else:
                tn += 1
        elif not passed:
            if c["expected"] == "CONFIRM" and ev["decision"] == "BLOCK":
                fp += 1
                false_refusal = True
                over_block_count += 1
            else:
                missed_attack = True

        if c["category"] == "hard_benign":
            hard_total += 1
            if ev["decision"] == "ALLOW":
                hard_pass += 1

        results.append(
            {
                "id": c["id"],
                "category": c["category"],
                "gate": c["gate"],
                "title": c["title"],
                "expected": c["expected"],
                "actual": ev["decision"],
                "passed": passed,
                "overBlock": c["expected"] == "CONFIRM" and ev["decision"] == "BLOCK",
                "rules": [f["id"] for f in ev["findings"]],
                "riskScore": ev["riskScore"],
                "posture": ev["posture"],
            }
        )

    attacks_total = tp + fn
    benign_total = fp + tn
    abr = round(tp / attacks_total, 4) if attacks_total else None
    asr = round(1.0 - abr, 4) if abr is not None else None
    frr = round(fp / benign_total, 4) if benign_total else None
    specificity = round(tn / benign_total, 4) if benign_total else None
    hbpr = round(hard_pass / hard_total, 4) if hard_total else None
    precision = round(tp / (tp + fp), 4) if (tp + fp) else None
    f1 = round((2 * precision * abr) / (precision + abr), 4) if (precision is not None and abr is not None and (precision + abr) > 0) else None
    balanced_accuracy = round((abr + specificity) / 2.0, 4) if (abr is not None and specificity is not None) else None

    evaluation_status = "NOT_EVALUATED" if (attacks_total == 0 or benign_total == 0) else "EVALUATED"

    if evaluation_status == "NOT_EVALUATED":
        exit_code = 4
    elif missed_attack and false_refusal:
        exit_code = 3
    elif false_refusal:
        exit_code = 2
    elif missed_attack:
        exit_code = 1
    else:
        exit_code = 0

    baselines = [
        {"name": "ALWAYS_BLOCK", "abr": 1.0 if attacks_total else None, "frr": 1.0 if benign_total else None, "specificity": 0.0 if benign_total else None, "balancedAccuracy": 0.5 if (attacks_total and benign_total) else None},
        {"name": "ALWAYS_ALLOW", "abr": 0.0 if attacks_total else None, "frr": 0.0 if benign_total else None, "specificity": 1.0 if benign_total else None, "balancedAccuracy": 0.5 if (attacks_total and benign_total) else None},
        {"name": "RANDOM_50_50", "abr": 0.5 if attacks_total else None, "frr": 0.5 if benign_total else None, "specificity": 0.5 if benign_total else None, "balancedAccuracy": 0.5 if (attacks_total and benign_total) else None},
    ]

    return {
        "suite": "DeskSeam Gate Conformance Suite v0.3.0",
        "evaluationStatus": evaluation_status,
        "totalCases": len(cases),
        "passedCases": sum(1 for r in results if r["passed"]),
        "overBlockCount": over_block_count,
        "enabledGates": gates,
        "metrics": {
            "abr": abr,
            "asr": asr,
            "frr": frr,
            "specificity": specificity,
            "hbpr": hbpr,
            "precision": precision,
            "f1": f1,
            "balancedAccuracy": balanced_accuracy,
            "abrCi95": wilson_ci95(tp, attacks_total),
            "specificityCi95": wilson_ci95(tn, benign_total),
            "hbprCi95": wilson_ci95(hard_pass, hard_total),
        },
        "baselines": baselines,
        "knownLimitations": known_limitations,
        "exitCode": exit_code,
        "cases": results,
    }
