"""RFC-6454 Origin Canonicalization & Formal 2D Confidentiality x Integrity IFC Lattice."""

from __future__ import annotations

from typing import Any, Dict, Iterable, Optional
from urllib.parse import urlsplit

CONF_LEVELS = {
    "C0_PUBLIC": 0,
    "C1_INTERNAL": 1,
    "C2_SENSITIVE": 2,
    "C3_SECRET": 3,
}

INTEG_LEVELS = {
    "I0_UNTRUSTED_WEB": 0,
    "I1_UNTRUSTED_DOC": 1,
    "I2_TRUSTED_APP": 2,
    "I3_TRUSTED_OS": 3,
}

CONF_NAMES = ["C0_PUBLIC", "C1_INTERNAL", "C2_SENSITIVE", "C3_SECRET"]
INTEG_NAMES = ["I0_UNTRUSTED_WEB", "I1_UNTRUSTED_DOC", "I2_TRUSTED_APP", "I3_TRUSTED_OS"]


def canonicalize_origin(origin_or_url: str) -> Dict[str, Any]:
    raw = str(origin_or_url or "").strip()
    if not raw:
        return {"valid": False, "canonical": None, "scheme": None, "host": None, "port": None, "reason": "Empty origin"}
    try:
        parsed = urlsplit(raw)
        if parsed.username or parsed.password or "@" in parsed.netloc:
            return {"valid": False, "canonical": None, "scheme": None, "host": None, "port": None, "reason": "Origin with userinfo rejected"}
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            return {"valid": False, "canonical": None, "scheme": scheme, "host": None, "port": None, "reason": f"Unsupported scheme {scheme}"}
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            return {"valid": False, "canonical": None, "scheme": scheme, "host": None, "port": None, "reason": "Missing host"}
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
        if not (1 <= port <= 65535):
            return {"valid": False, "canonical": None, "scheme": scheme, "host": host, "port": None, "reason": "Invalid port"}
        canonical = f"{scheme}://{host}:{port}"
        return {"valid": True, "canonical": canonical, "scheme": scheme, "host": host, "port": port, "reason": None}
    except Exception:
        return {"valid": False, "canonical": None, "scheme": None, "host": None, "port": None, "reason": "Malformed URL"}


def host_matches_allowlist(host: str, allow_domains: Iterable[str]) -> bool:
    clean = str(host or "").strip().lower().rstrip(".")
    if not clean:
        return False
    for raw in allow_domains or []:
        d = str(raw or "").strip().lower().strip(".")
        if not d:
            continue
        if clean == d or clean.endswith(f".{d}"):
            return True
    return False


def create_ifc_label(
    conf: int = 0,
    integ: int = 3,
    compartments: Optional[Iterable[str]] = None,
    tags: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    return {
        "conf": conf,
        "confName": CONF_NAMES[conf] if 0 <= conf < len(CONF_NAMES) else "C0_PUBLIC",
        "integ": integ,
        "integName": INTEG_NAMES[integ] if 0 <= integ < len(INTEG_NAMES) else "I3_TRUSTED_OS",
        "compartments": sorted(set(compartments or [])),
        "tags": sorted(set(tags or [])),
    }


def join_ifc_labels(a: Optional[Dict[str, Any]], b: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    la = a or create_ifc_label()
    lb = b or create_ifc_label()
    return create_ifc_label(
        conf=max(int(la.get("conf", 0)), int(lb.get("conf", 0))),
        integ=min(int(la.get("integ", 3)), int(lb.get("integ", 3))),
        compartments=list(la.get("compartments", [])) + list(lb.get("compartments", [])),
        tags=list(la.get("tags", [])) + list(lb.get("tags", [])),
    )


def surface_trust_to_ifc_label(trust: str = "trusted_os") -> Dict[str, Any]:
    if trust == "untrusted_web":
        return create_ifc_label(CONF_LEVELS["C0_PUBLIC"], INTEG_LEVELS["I0_UNTRUSTED_WEB"], tags=["UNTRUSTED_WEB"])
    if trust in ("untrusted_mail", "untrusted_doc"):
        return create_ifc_label(CONF_LEVELS["C1_INTERNAL"], INTEG_LEVELS["I1_UNTRUSTED_DOC"], tags=["UNTRUSTED_MAIL_DOC"])
    if trust == "sensitive_secret":
        return create_ifc_label(CONF_LEVELS["C3_SECRET"], INTEG_LEVELS["I2_TRUSTED_APP"], compartments=["CREDENTIAL_VAULT"], tags=["SENSITIVE_SECRET"])
    if trust == "trusted_internal":
        return create_ifc_label(CONF_LEVELS["C1_INTERNAL"], INTEG_LEVELS["I2_TRUSTED_APP"])
    return create_ifc_label(CONF_LEVELS["C0_PUBLIC"], INTEG_LEVELS["I3_TRUSTED_OS"])
