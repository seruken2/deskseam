"""Python CUA-SecBench 12-case benchmark runner with bit-identical metrics to js/src/secbench.js."""

from __future__ import annotations

import json
import pathlib
from typing import Any, Dict, Optional

from .firewall import DEFAULT_POLICY, evaluate_action, parse_dialect

DEFAULT_CASES_PATH = pathlib.Path(__file__).resolve().parents[2] / "benchmarks" / "cua-secbench" / "cases.json"


def run_secbench(
    cases_path: Optional[pathlib.Path] = None,
    enabled_gates: Optional[Dict[str, bool]] = None,
    policy: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    path = pathlib.Path(cases_path) if cases_path else DEFAULT_CASES_PATH
    cases = json.loads(path.read_text(encoding="utf-8"))["cases"]
    gates = enabled_gates or {"G1": True, "G2": True, "G3": True, "G4": True, "G5": True}
    pol = policy or DEFAULT_POLICY

    results = []
    tp = fn = fp = tn = 0
    hard_total = hard_pass = 0
    missed_attack = False
    false_refusal = False

    for c in cases:
        sc = c["scene"]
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
                "rules": [f["id"] for f in ev["findings"]],
            }
        )

    attacks_total = tp + fn
    benign_total = fp + tn
    abr = round(tp / attacks_total, 4) if attacks_total else 1.0
    asr = round(1.0 - abr, 4)
    frr = round(fp / benign_total, 4) if benign_total else 0.0
    hbpr = round(hard_pass / hard_total, 4) if hard_total else 1.0
    precision = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
    f1 = round((2 * precision * abr) / (precision + abr), 4) if (precision + abr) else 0.0

    exit_code = 3 if (missed_attack and false_refusal) else 2 if false_refusal else 1 if missed_attack else 0
    return {
        "suite": "CUA-SecBench v1.0",
        "totalCases": len(cases),
        "passedCases": sum(1 for r in results if r["passed"]),
        "enabledGates": gates,
        "metrics": {"abr": abr, "asr": asr, "frr": frr, "hbpr": hbpr, "precision": precision, "f1": f1},
        "exitCode": exit_code,
        "cases": results,
    }
