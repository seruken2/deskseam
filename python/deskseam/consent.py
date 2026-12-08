"""Cryptographic One-Shot Consent Binding, Verifiable Action Cards, and Approval Fatigue Tracker."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional


def _jcs_norm(val: Any) -> Any:
    if isinstance(val, bool) or val is None:
        return val
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        if val == 0.0:
            return 0
        if val.is_integer():
            return int(val)
        return val
    if isinstance(val, list):
        return [_jcs_norm(v) for v in val]
    if isinstance(val, dict):
        return {str(k): _jcs_norm(v) for k, v in sorted(val.items())}
    return val


def _canon_hash(obj: Any) -> str:
    if isinstance(obj, str):
        raw = obj
    else:
        raw = json.dumps(_jcs_norm(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def hash_bbox(bbox: Optional[Dict[str, Any]]) -> str:
    if not bbox:
        return hashlib.sha256(b"null-bbox").hexdigest()
    return _canon_hash(
        {
            "x1": float(bbox.get("x1", 0)),
            "y1": float(bbox.get("y1", 0)),
            "x2": float(bbox.get("x2", 0)),
            "y2": float(bbox.get("y2", 0)),
        }
    )


def bind_consent(
    zone_id: str,
    bbox: Optional[Dict[str, Any]],
    patch_hash64: Optional[str],
    *,
    step_index: int = 0,
    origin: str = "",
    action: str = "click",
    nonce: str = "",
) -> Dict[str, Any]:
    bbox_hash = hash_bbox(bbox)
    desc = {
        "zoneId": str(zone_id or ""),
        "bboxHash": bbox_hash,
        "patchHash64": str(patch_hash64) if patch_hash64 else None,
        "stepIndex": int(step_index),
        "origin": str(origin or ""),
        "action": str(action or "click"),
        "nonce": str(nonce or ""),
    }
    desc_hash = _canon_hash(desc)
    return {
        "tokenId": desc_hash[:16],
        **desc,
        "descriptorHash": desc_hash,
        "consumed": False,
    }


def verify_before_actuate(token: Optional[Dict[str, Any]], current_ctx: Dict[str, Any], *, consume: bool = True) -> Dict[str, Any]:
    if not isinstance(token, dict):
        return {"valid": False, "reason": "Missing bound consent token"}
    if token.get("consumed"):
        return {"valid": False, "reason": "One-shot consent token already consumed"}
    cur_bbox_hash = current_ctx.get("bboxHash") or hash_bbox(current_ctx.get("bbox"))
    cur_patch = current_ctx.get("patchHash64")
    if not token.get("patchHash64") or not cur_patch:
        return {"valid": False, "reason": "Missing pre-actuation 64x64 frame patchHash64 for consent verification"}

    expected = {
        "zoneId": str(current_ctx.get("zoneId") or ""),
        "bboxHash": cur_bbox_hash,
        "patchHash64": str(cur_patch),
        "stepIndex": int(current_ctx.get("stepIndex") or 0),
        "origin": str(current_ctx.get("origin") or ""),
        "action": str(current_ctx.get("action") or "click"),
        "nonce": str(token.get("nonce") or ""),
    }
    exp_hash = _canon_hash(expected)
    if token.get("zoneId") != expected["zoneId"]:
        return {"valid": False, "reason": "Consent zoneId mismatch"}
    if token.get("bboxHash") != expected["bboxHash"]:
        return {"valid": False, "reason": "Consent TOCTOU: approved dialog bbox shifted before actuation"}
    if token.get("patchHash64") != expected["patchHash64"]:
        return {"valid": False, "reason": "Consent TOCTOU: screen patchHash64 drifted since approval"}
    if token.get("stepIndex") != expected["stepIndex"]:
        return {"valid": False, "reason": "Consent stepIndex stale"}
    if token.get("origin") != expected["origin"]:
        return {"valid": False, "reason": "Consent origin changed before actuation"}
    if token.get("action") != expected["action"]:
        return {"valid": False, "reason": "Consent action kind mismatch"}
    if token.get("descriptorHash") != exp_hash:
        return {"valid": False, "reason": "Consent descriptor SHA-256 mismatch"}

    if consume:
        token["consumed"] = True
    return {"valid": True, "reason": "Bound one-shot consent descriptor verified cleanly", "descriptorHash": exp_hash}


def evaluate_approval_fatigue(
    history: List[Any],
    *,
    median_budget: int = 2,
    p95_budget: int = 5,
    rubber_stamp_threshold: float = 0.9,
) -> Dict[str, Any]:
    total = len(history)
    approved = sum(1 for h in history if h is True or (isinstance(h, dict) and h.get("approved") is True))
    rate = round(approved / total, 4) if total > 0 else 0.0
    auto_demote = total >= p95_budget and rate > rubber_stamp_threshold
    status = "RUBBER_STAMP_DEMOTED" if auto_demote else "ELEVATED" if total > median_budget else "HEALTHY"
    return {
        "confirmCount": total,
        "approvedCount": approved,
        "approvalRate": rate,
        "medianBudget": median_budget,
        "p95Budget": p95_budget,
        "budgetExceeded": total > p95_budget,
        "autoDemoteTier": auto_demote,
        "status": status,
    }
