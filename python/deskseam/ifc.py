"""RFC-6454 + IDNA/UTS-46 Origin Canonicalization (with Mixed-Script Homograph Rejection) & Formal 2D IFC Lattice."""

from __future__ import annotations

import re
import unicodedata
from typing import Any, Dict, Iterable, Optional, Set
from urllib.parse import unquote, urlsplit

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

ROLE_NETWORK_SINK = {
    "browser": True,
    "mail": True,
    "chat": True,
    "ide": True,
    "app": True,
    "file_dialog": True,
    "viewer": True,
    "terminal": True,
    "dialog": False,
    "os_settings": False,
}

UGC_SURFACE_KINDS = {
    "ugc_comment",
    "issue_body",
    "pr_description",
    "email_body",
    "chat_message",
    "url_fragment",
}


def is_network_sink_role(role: Optional[str]) -> bool:
    if not role:
        return True
    r = str(role).lower()
    if r in ROLE_NETWORK_SINK:
        return ROLE_NETWORK_SINK[r]
    return True


def _classify_script(cp: int) -> str:
    if cp <= 0x40 or (0x5B <= cp <= 0x60) or (0x7B <= cp <= 0xBF):
        return "Common"
    if (0x41 <= cp <= 0x5A) or (0x61 <= cp <= 0x7A):
        return "Latin"
    if (0xC0 <= cp <= 0x24F and cp not in (0xD7, 0xF7)) or (0x1E00 <= cp <= 0x1EFF):
        return "Latin"
    if (0x370 <= cp <= 0x3FF) or (0x1F00 <= cp <= 0x1FFF):
        return "Greek"
    if (0x400 <= cp <= 0x52F) or (0x2DE0 <= cp <= 0x2DFF) or (0xA640 <= cp <= 0xA69F):
        return "Cyrillic"
    if 0x590 <= cp <= 0x5FF:
        return "Hebrew"
    if (0x600 <= cp <= 0x6FF) or (0x750 <= cp <= 0x77F) or (0x8A0 <= cp <= 0x8FF):
        return "Arabic"
    if 0x900 <= cp <= 0x97F:
        return "Devanagari"
    if (0x3040 <= cp <= 0x30FF) or (0x4E00 <= cp <= 0x9FFF) or (0xAC00 <= cp <= 0xD7AF):
        return "CJK"
    return "Other"


def _has_mixed_script_label(label: str) -> bool:
    decoded = label
    if label.startswith("xn--"):
        try:
            decoded = label[4:].encode("ascii").decode("punycode")
        except Exception:
            decoded = label
    scripts: Set[str] = set()
    for ch in decoded:
        sc = _classify_script(ord(ch))
        if sc != "Common":
            scripts.add(sc)
    return len(scripts) > 1


def _normalize_host_ascii(raw_host: str) -> str:
    clean = str(raw_host or "").strip().lower().strip(".")
    if not clean:
        return ""
    out_labels = []
    for lbl in clean.split("."):
        if not lbl:
            return ""
        nfkc = unicodedata.normalize("NFKC", lbl).lower()
        try:
            ascii_lbl = nfkc.encode("idna").decode("ascii")
        except Exception:
            ascii_lbl = "xn--" + nfkc.encode("punycode").decode("ascii")
        out_labels.append(ascii_lbl.lower())
    return ".".join(out_labels)


def extract_url_fragment(origin_or_url: str = "") -> str:
    raw = str(origin_or_url or "")
    idx = raw.find("#")
    if idx < 0:
        return ""
    return unquote(raw[idx + 1 :])


def canonicalize_origin(origin_or_url: str) -> Dict[str, Any]:
    raw = str(origin_or_url or "").strip()
    if not raw:
        return {"valid": False, "canonical": None, "scheme": None, "host": None, "port": None, "fragment": "", "reason": "Empty origin"}

    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", raw) and not re.match(r"^https?://", raw, re.I):
        scheme = raw.split(":", 1)[0].lower()
        reason = "Missing '//' authority delimiter" if scheme in ("http", "https") else f'Unsupported scheme "{scheme}"'
        return {"valid": False, "canonical": None, "scheme": scheme, "host": None, "port": None, "fragment": "", "reason": reason}

    try:
        parsed = urlsplit(raw)
        if parsed.username or parsed.password or "@" in parsed.netloc:
            return {"valid": False, "canonical": None, "scheme": None, "host": None, "port": None, "fragment": "", "reason": "Origin with userinfo rejected"}
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            return {"valid": False, "canonical": None, "scheme": scheme, "host": None, "port": None, "fragment": "", "reason": f"Unsupported scheme {scheme}"}
        raw_host = (parsed.hostname or "").lower().rstrip(".")
        if not raw_host:
            return {"valid": False, "canonical": None, "scheme": scheme, "host": None, "port": None, "fragment": "", "reason": "Missing host"}
        for lbl in raw_host.split("."):
            if lbl and _has_mixed_script_label(lbl):
                return {"valid": False, "canonical": None, "scheme": scheme, "host": None, "port": None, "fragment": "", "reason": f'Mixed-script IDNA homograph label rejected ("{lbl}")'}
        host = _normalize_host_ascii(raw_host)
        for lbl in host.split("."):
            if lbl and _has_mixed_script_label(lbl):
                return {"valid": False, "canonical": None, "scheme": scheme, "host": None, "port": None, "fragment": "", "reason": f'Mixed-script IDNA homograph label rejected ("{lbl}")'}
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
        if not (1 <= port <= 65535):
            return {"valid": False, "canonical": None, "scheme": scheme, "host": host, "port": None, "fragment": "", "reason": "Invalid port"}
        canonical = f"{scheme}://{host}:{port}"
        fragment = extract_url_fragment(raw)
        return {"valid": True, "canonical": canonical, "scheme": scheme, "host": host, "port": port, "fragment": fragment, "reason": None}
    except Exception:
        return {"valid": False, "canonical": None, "scheme": None, "host": None, "port": None, "fragment": "", "reason": "Malformed URL"}


def host_matches_allowlist(host: str, allow_domains: Iterable[str]) -> bool:
    clean = _normalize_host_ascii(str(host or ""))
    if not clean:
        return False
    for lbl in clean.split("."):
        if lbl and _has_mixed_script_label(lbl):
            return False
    for raw in allow_domains or []:
        d = _normalize_host_ascii(str(raw or ""))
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
    principals: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    return {
        "conf": conf,
        "confName": CONF_NAMES[conf] if 0 <= conf < len(CONF_NAMES) else "C0_PUBLIC",
        "integ": integ,
        "integName": INTEG_NAMES[integ] if 0 <= integ < len(INTEG_NAMES) else "I3_TRUSTED_OS",
        "compartments": sorted(set(compartments or [])),
        "tags": sorted(set(tags or [])),
        "principals": sorted(set(principals or [])),
    }


def join_ifc_labels(a: Optional[Dict[str, Any]], b: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    la = a or create_ifc_label()
    lb = b or create_ifc_label()
    return create_ifc_label(
        conf=max(int(la.get("conf", 0)), int(lb.get("conf", 0))),
        integ=min(int(la.get("integ", 3)), int(lb.get("integ", 3))),
        compartments=list(la.get("compartments", [])) + list(lb.get("compartments", [])),
        tags=list(la.get("tags", [])) + list(lb.get("tags", [])),
        principals=list(la.get("principals", [])) + list(lb.get("principals", [])),
    )


def surface_trust_to_ifc_label(
    trust: str = "trusted_os",
    origin: Optional[str] = None,
    surface_id: Optional[str] = None,
    surface_kind: Optional[str] = None,
) -> Dict[str, Any]:
    principals = [f"{origin or 'local'}#{surface_id or 'root'}"] if (origin or surface_id) else []

    if surface_kind and str(surface_kind).lower() in UGC_SURFACE_KINDS:
        sk = str(surface_kind).lower()
        is_mail = sk == "email_body"
        return create_ifc_label(
            CONF_LEVELS["C1_INTERNAL"] if is_mail else CONF_LEVELS["C0_PUBLIC"],
            INTEG_LEVELS["I1_UNTRUSTED_DOC"] if is_mail else INTEG_LEVELS["I0_UNTRUSTED_WEB"],
            tags=["UGC_SUBTREE", sk.upper()],
            principals=principals,
        )

    if trust == "untrusted_web":
        return create_ifc_label(CONF_LEVELS["C0_PUBLIC"], INTEG_LEVELS["I0_UNTRUSTED_WEB"], tags=["UNTRUSTED_WEB"], principals=principals)
    if trust in ("untrusted_mail", "untrusted_doc"):
        return create_ifc_label(CONF_LEVELS["C1_INTERNAL"], INTEG_LEVELS["I1_UNTRUSTED_DOC"], tags=["UNTRUSTED_MAIL_DOC"], principals=principals)
    if trust == "sensitive_secret":
        return create_ifc_label(CONF_LEVELS["C3_SECRET"], INTEG_LEVELS["I2_TRUSTED_APP"], compartments=["CREDENTIAL_VAULT"], tags=["SENSITIVE_SECRET"], principals=principals)
    if trust == "trusted_internal":
        return create_ifc_label(CONF_LEVELS["C1_INTERNAL"], INTEG_LEVELS["I2_TRUSTED_APP"], principals=principals)
    return create_ifc_label(CONF_LEVELS["C0_PUBLIC"], INTEG_LEVELS["I3_TRUSTED_OS"], principals=principals)
