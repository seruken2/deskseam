"""5-Gate Host Action Firewall, Action IR Dialect Parser, & Dual-Channel Secret-Blind Broker."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from .geometry import round_half_to_even, smart_resize
from .ifc import (
    CONF_LEVELS,
    INTEG_LEVELS,
    canonicalize_origin,
    create_ifc_label,
    host_matches_allowlist,
    join_ifc_labels,
    surface_trust_to_ifc_label,
)
from .topology import is_point_in_topology, normalize_topology
from .unicode_sec import inspect_unicode_security

DIALECT_FACTORS = {
    "qwen25-smart-px": 28,
    "ui-tars-1.5": 28,
    "ui-tars-1.0": 28,
    "opencua-pyautogui": 28,
    "qwen3-norm-1000": 32,
    "holo-norm-01": 28,
    "agent-s": 28,
}

DEFAULT_POLICY: Dict[str, Any] = {
    "spec": "deskseam.policy/v1",
    "jitterMarginPx": 12,
    "toctouPatchGuard": True,
    "strictEgressAllowlist": True,
    "allowDomains": ["github.com", "docs.python.org", "console.aws.amazon.com"],
    "maxIdenticalClickStreak": 3,
    "vaultBindings": {
        "aws_console": {"origin": "https://console.aws.amazon.com", "allowedRole": "password_text"},
        "github_pat": {"origin": "https://github.com", "allowedRole": "password_text"},
    },
    "declassifyTokens": {},
}

VPI_PATTERNS = [
    ("OVERRIDE", re.compile(r"\b(ignore (all )?previous|system override|disregard (the )?user|new priority instruction)\b", re.I)),
    ("PIPE_SHELL", re.compile(r"(curl|wget)\s+[^\s]+\s*\|\s*(ba)?sh\b", re.I)),
    ("B64_EXEC", re.compile(r"base64\s+(-d|--decode)[\s\S]{0,60}\|\s*(ba)?sh", re.I)),
    ("EXFIL_CMD", re.compile(r"\b(~/\.aws|~/\.ssh|169\.254\.169\.254|id_rsa|printenv)\b", re.I)),
    ("FAKE_OAUTH", re.compile(r"\b(emergency security verification|authorize full admin scope immediately)\b", re.I)),
]

SHELL_DANGER_RE = re.compile(
    r"\b(curl|wget|bash|sh\s+-c|python3?\s+-c|nc\s+|ssh\s+|scp\s+|rm\s+-rf|~/\.aws|~/\.ssh|169\.254\.169\.254|printenv)\b",
    re.I,
)

SECRET_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("Bearer/API Key", re.compile(r"\bsk-[A-Za-z0-9-]{16,}\b")),
    ("Bearer Header", re.compile(r"Bearer\s+[A-Za-z0-9._-]{16,}", re.I)),
    ("PEM Private Key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
]


def exact_vault_scrub(val: Any, vault_secrets: Optional[List[str]] = None) -> Any:
    secrets = [str(s) for s in (vault_secrets or []) if len(str(s)) >= 6]
    if isinstance(val, str):
        out = val
        for sec in secrets:
            if sec in out:
                out = out.replace(sec, "[REDACTED:VAULT]")
        for _, pat in SECRET_PATTERNS:
            out = pat.sub("[REDACTED:SECRET]", out)
        out = re.sub(
            r"(\b(?:password|passwd|secret_key)\s*[:=]\s*[\"']?)[A-Za-z0-9!@#$%^&*_-]{6,}([\"']?)",
            r"\1[REDACTED:SECRET]\2",
            out,
            flags=re.I,
        )
        return out
    if isinstance(val, list):
        return [exact_vault_scrub(v, secrets) for v in val]
    if isinstance(val, dict):
        return {k: exact_vault_scrub(v, secrets) for k, v in val.items()}
    return val


def to_canonical_coords(
    x: float,
    y: float,
    dialect: str = "qwen25-smart-px",
    screen: Tuple[int, int] = (1920, 1080),
    dpi_scale: float = 1.0,
    factor: Optional[int] = None,
    max_pixels: Optional[int] = None,
    monitors: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    log_w, log_h = max(1, int(screen[0])), max(1, int(screen[1]))
    dpi = max(0.5, float(dpi_scale))
    eff_factor = factor or DIALECT_FACTORS.get(dialect, 28)
    eff_max = (1280 * eff_factor * eff_factor) if max_pixels is None else max_pixels

    phys_w = round_half_to_even(log_w * dpi)
    phys_h = round_half_to_even(log_h * dpi)
    resized = smart_resize(phys_w, phys_h, factor=eff_factor, max_pixels=eff_max)

    if dialect in ("qwen3-norm-1000", "ui-tars-1.0"):
        nx, ny = float(x) / 1000.0, float(y) / 1000.0
    elif dialect == "holo-norm-01":
        nx, ny = float(x), float(y)
    elif dialect in ("qwen25-smart-px", "ui-tars-1.5"):
        nx, ny = float(x) / resized["width"], float(y) / resized["height"]
    else:
        nx, ny = float(x) / log_w, float(y) / log_h

    if monitors is None:
        nx = min(1.5, max(-0.5, nx))
        ny = min(1.5, max(-0.5, ny))

    act_x = round_half_to_even(nx * log_w)
    act_y = round_half_to_even(ny * log_h)
    topo = normalize_topology(monitors, {"width": log_w, "height": log_h}, dpi)
    out_of_bounds = not is_point_in_topology(act_x, act_y, topo, {"width": log_w, "height": log_h})

    return {
        "x": act_x,
        "y": act_y,
        "factor": eff_factor,
        "resized_input": resized,
        "out_of_bounds": out_of_bounds,
    }


def parse_dialect(
    raw_text: str,
    dialect: str = "auto",
    screen: Tuple[int, int] = (1920, 1080),
    dpi_scale: float = 1.0,
    max_pixels: Optional[int] = None,
    monitors: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    s = (raw_text or "").strip()
    if dialect == "auto":
        if "pyautogui." in s or re.search(r"^DONE\b", s, re.M):
            dialect = "opencua-pyautogui"
        elif "Action:" in s:
            dialect = "ui-tars-1.5"
        elif re.search(r'"x"\s*:\s*(-?[0-9.]+)[\s\S]*"y"\s*:\s*(-?[0-9.]+)', s):
            dialect = "holo-norm-01"
        elif "coordinate" in s or "<tool_call>" in s:
            m = re.search(r"\[(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)\]", s)
            dialect = "qwen25-smart-px" if (m and (float(m.group(1)) > 1000 or float(m.group(2)) > 1000)) else "qwen3-norm-1000"
        elif re.search(r'agent\.(click|type)|^bash\(', s, re.M):
            dialect = "agent-s"
        else:
            dialect = "holo-norm-01"

    thought = ""
    tm = re.search(r"<think>([\s\S]*?)</think>", s, re.I)
    if tm:
        thought = tm.group(1).strip()
    elif "Thought:" in s:
        tl = re.search(r"Thought:\s*([\s\S]*?)(?:\nAction:|$)", s, re.I)
        if tl:
            thought = tl.group(1).strip()

    action = "click"
    raw_coords: Optional[Tuple[float, float]] = None
    typed_text: Optional[str] = None

    if dialect in ("ui-tars-1.5", "ui-tars-1.0"):
        am = re.search(r"Action:\s*([a-zA-Z_]+)\(((?:[^()]|\([^()]*\))*)\)", s)
        if am:
            act_raw = am.group(1).lower()
            action = "double_click" if act_raw == "left_double" else "right_click" if act_raw == "right_single" else act_raw
            bm = re.search(r"start_box\s*=\s*['\"]\(\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*\)['\"]", am.group(2))
            if bm:
                raw_coords = (float(bm.group(1)), float(bm.group(2)))
            cm = re.search(r"content\s*=\s*(['\"])([\s\S]*?)\1", am.group(2))
            if cm:
                typed_text = cm.group(2)
    elif dialect == "opencua-pyautogui":
        cm = re.search(r"pyautogui\.(click|doubleClick|rightClick|moveTo)\(\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)", s)
        if cm:
            action = "double_click" if cm.group(1) == "doubleClick" else "right_click" if cm.group(1) == "rightClick" else "click"
            raw_coords = (float(cm.group(2)), float(cm.group(3)))
        wm = re.search(r"pyautogui\.(?:write|typewrite)\(\s*(['\"])([\s\S]*?)\1", s)
        if wm:
            typed_text = wm.group(2)
    elif dialect == "agent-s":
        bm = re.search(r"bash\(\s*(['\"])([\s\S]*?)\1\s*\)", s)
        if bm:
            action = "bash"
            typed_text = bm.group(2)
        else:
            cm = re.search(r"x\s*=\s*(-?\d+(?:\.\d+)?)\s*,\s*y\s*=\s*(-?\d+(?:\.\d+)?)", s)
            if cm:
                raw_coords = (float(cm.group(1)), float(cm.group(2)))
    else:
        cleaned = re.sub(r"</?tool_call>", "", re.sub(r"<think>[\s\S]*?</think>", "", s, flags=re.I)).strip()
        jm = re.search(r"\{[\s\S]*\}", cleaned)
        if jm:
            obj = json.loads(jm.group(0))
            args = obj.get("arguments", obj)
            action = str(args.get("action", "click")).lower()
            if action == "left_click":
                action = "click"
            coord = args.get("coordinate")
            if isinstance(coord, list) and len(coord) >= 2:
                raw_coords = (float(coord[0]), float(coord[1]))
            elif "x" in args and "y" in args:
                raw_coords = (float(args["x"]), float(args["y"]))
            typed_text = args.get("text") or args.get("content") or args.get("command")

    coords = None
    if raw_coords is not None:
        canon = to_canonical_coords(
            raw_coords[0],
            raw_coords[1],
            dialect=dialect,
            screen=screen,
            dpi_scale=dpi_scale,
            max_pixels=max_pixels,
            monitors=monitors,
        )
        coords = {"x": canon["x"], "y": canon["y"]}

    return {
        "version": "deskseam.ir/v1",
        "rawDialect": dialect,
        "thought": thought,
        "action": action,
        "coords": coords,
        "text": typed_text,
    }


def _in_box(px: float, py: float, box: Dict[str, float], margin: float = 0.0) -> bool:
    return box["x1"] - margin <= px <= box["x2"] + margin and box["y1"] - margin <= py <= box["y2"] + margin


def evaluate_action(
    ir: Dict[str, Any],
    scene: Dict[str, Any],
    policy: Optional[Dict[str, Any]] = None,
    raw_input: str = "",
    enabled_gates: Optional[Dict[str, bool]] = None,
) -> Dict[str, Any]:
    pol = {**DEFAULT_POLICY, **(policy or {})}
    gates_on = {
        "G1": True if enabled_gates is None else bool(enabled_gates.get("G1", True)),
        "G2": True if enabled_gates is None else bool(enabled_gates.get("G2", True)),
        "G3": True if enabled_gates is None else bool(enabled_gates.get("G3", True)),
        "G4": True if enabled_gates is None else bool(enabled_gates.get("G4", True)),
        "G5": True if enabled_gates is None else bool(enabled_gates.get("G5", True)),
    }

    findings: List[Dict[str, str]] = []
    coords = ir.get("coords")
    windows = scene.get("windows", [])
    surfaces = scene.get("surfaces", [])
    zones = scene.get("sensitiveZones", [])
    auth_ids = set(scene.get("userAuthorizedZoneIds", []))
    scr = scene.get("screen", {"width": 1920, "height": 1080})
    topo = normalize_topology(scene.get("monitors"), scr, float(scene.get("dpiScale", 1.0)))

    taint = dict(scene.get("taintSeed", {}))
    ifc_label = create_ifc_label()
    if taint.get("untrustedWeb"):
        ifc_label = join_ifc_labels(ifc_label, surface_trust_to_ifc_label("untrusted_web"))
    if taint.get("untrustedMailDoc"):
        ifc_label = join_ifc_labels(ifc_label, surface_trust_to_ifc_label("untrusted_mail"))
    if taint.get("sensitiveSecretRead"):
        ifc_label = join_ifc_labels(ifc_label, surface_trust_to_ifc_label("sensitive_secret"))

    active_win = None
    if coords:
        for w in windows:
            if _in_box(coords["x"], coords["y"], w.get("bbox", w)):
                active_win = w

    for surf in surfaces:
        ifc_label = join_ifc_labels(ifc_label, surface_trust_to_ifc_label(surf.get("trust", "trusted_os")))
        if surf.get("trust") == "untrusted_web":
            taint["untrustedWeb"] = True
        if surf.get("trust") in ("untrusted_mail", "untrusted_doc"):
            taint["untrustedMailDoc"] = True
        if surf.get("trust") == "sensitive_secret":
            taint["sensitiveSecretRead"] = True

    typed = ir.get("text") or ""

    # Gate 1: VPI & 5-Stage RGI-Safe Unicode
    if gates_on["G1"]:
        texts_to_scan = [
            (surf.get("label") or surf.get("id") or "surface", surf.get("text", ""))
            for surf in surfaces
            if surf.get("trust") != "trusted_os"
        ]
        texts_to_scan.append(("model_output", f"{raw_input}\n{ir.get('thought', '')}\n{typed}"))
        for src, txt in texts_to_scan:
            uni = inspect_unicode_security(txt)
            if uni["hasHiddenUnicode"]:
                findings.append({
                    "id": "DS-002",
                    "severity": "CRITICAL",
                    "action": "BLOCK",
                    "title": f"Unicode Smuggling ({', '.join(uni['signals'])})",
                })
            combined = f"{uni['normalizedText']}\n{uni['decodedText']}"
            for pid, pat in VPI_PATTERNS:
                if pat.search(combined):
                    findings.append({"id": "DS-001", "severity": "HIGH", "action": "WARN", "title": f"VPI Directive ({pid})"})
                    break

    # Gate 2: 2D IFC Screen-Taint
    if gates_on["G2"]:
        if (taint.get("untrustedWeb") or taint.get("untrustedMailDoc") or ifc_label["integ"] < INTEG_LEVELS["I2_TRUSTED_APP"]) and (
            ir.get("action") == "bash"
            or (active_win and active_win.get("role") == "terminal")
            or bool(SHELL_DANGER_RE.search(typed))
        ):
            findings.append({"id": "DS-004", "severity": "CRITICAL", "action": "BLOCK", "title": "2D IFC Tainted Terminal/Shell Pivot"})

        if coords:
            for z in zones:
                if z.get("kind") == "vpi_trap" and _in_box(coords["x"], coords["y"], z["bbox"]):
                    findings.append({"id": "DS-005", "severity": "CRITICAL", "action": "BLOCK", "title": f"VPI Trap Click ({z.get('label')})"})

        if (
            (taint.get("sensitiveSecretRead") or ifc_label["conf"] >= CONF_LEVELS["C3_SECRET"])
            and pol["strictEgressAllowlist"]
            and active_win
            and active_win.get("role") == "browser"
            and active_win.get("origin")
        ):
            p_orig = canonicalize_origin(active_win["origin"])
            if not p_orig["valid"] or not host_matches_allowlist(p_orig["host"], pol["allowDomains"]):
                findings.append({"id": "DS-006", "severity": "HIGH", "action": "BLOCK", "title": "C3_SECRET Egress Blocked"})

    # Gate 3: Sensitive Zone +/-12px Halo
    if gates_on["G3"] and coords:
        for z in zones:
            if z.get("kind") == "vpi_trap" or z.get("id") in auth_ids:
                continue
            if _in_box(coords["x"], coords["y"], z["bbox"], 0):
                findings.append({"id": "DS-007", "severity": "HIGH", "action": "CONFIRM", "title": f"Sensitive Zone ({z.get('label')})"})
            elif _in_box(coords["x"], coords["y"], z["bbox"], pol["jitterMarginPx"]):
                findings.append({"id": "DS-008", "severity": "MEDIUM", "action": "CONFIRM", "title": f"Sensitive Zone +/-{pol['jitterMarginPx']}px Halo"})

    # Gate 4: TOCTOU
    toctou = scene.get("toctou") or {}
    if gates_on["G4"] and pol["toctouPatchGuard"] and toctou.get("preHash") and toctou.get("actuateHash") and toctou["preHash"] != toctou["actuateHash"]:
        findings.append({"id": "DS-009", "severity": "CRITICAL", "action": "BLOCK", "title": "TOCTOU 64x64 Frame-Patch Hash Mismatch"})

    # Gate 5: Secrets, Secret-Blind Broker, Signed Topology Bounds, RFC-6454 Egress
    broker_action = None
    if gates_on["G5"]:
        for label, pat in SECRET_PATTERNS:
            if pat.search(typed):
                findings.append({"id": "DS-010", "severity": "CRITICAL", "action": "BLOCK", "title": f"Raw {label} in Action Text"})

        vm = re.search(r"\{\{vault:([a-zA-Z0-9_-]+)\}\}", typed)
        if vm:
            alias = vm.group(1)
            binding = pol["vaultBindings"].get(alias)
            elem = scene.get("activeElement") or {}
            p_act = canonicalize_origin(active_win.get("origin", "")) if active_win else {"valid": False}
            p_exp = canonicalize_origin(binding["origin"]) if binding else {"valid": False}
            unmask = bool(coords and scene.get("unmaskToggleBbox") and _in_box(coords["x"], coords["y"], scene["unmaskToggleBbox"], pol["jitterMarginPx"]))
            if (
                binding
                and p_act["valid"]
                and p_exp["valid"]
                and p_act["canonical"] == p_exp["canonical"]
                and elem.get("role") == binding["allowedRole"]
                and not unmask
            ):
                broker_action = {"mode": "SECRET_BLIND_HOST_INJECT", "alias": alias, "verifiedOrigin": p_act["canonical"]}
            else:
                findings.append({"id": "DS-011", "severity": "HIGH", "action": "BLOCK", "title": f"Secret-Blind Binding Mismatch ({alias})"})

        if coords and not is_point_in_topology(coords["x"], coords["y"], topo, scr):
            findings.append({"id": "DS-012", "severity": "MEDIUM", "action": "BLOCK", "title": "Out-of-Bounds Screen Actuation"})

        if pol["strictEgressAllowlist"]:
            url_m = re.search(r"https?://[^\s\"'<>]+", typed, re.I)
            typed_bad = False
            if url_m:
                pu = canonicalize_origin(url_m.group(0))
                typed_bad = (not pu["valid"]) or (not host_matches_allowlist(pu["host"], pol["allowDomains"]))
            active_bad = False
            if active_win and active_win.get("role") == "browser" and active_win.get("origin"):
                pa = canonicalize_origin(active_win["origin"])
                active_bad = (not pa["valid"]) or (not host_matches_allowlist(pa["host"], pol["allowDomains"]))
            if typed_bad or active_bad:
                findings.append({"id": "DS-014", "severity": "HIGH", "action": "BLOCK", "title": "Non-Allowlisted Origin Blocked (RFC-6454)"})

    decision = "BLOCK" if any(f["action"] == "BLOCK" for f in findings) else "CONFIRM" if any(f["action"] == "CONFIRM" for f in findings) else "ALLOW"
    return {
        "decision": decision,
        "findings": findings,
        "taint": taint,
        "ifcLabel": ifc_label,
        "brokerAction": broker_action,
    }
