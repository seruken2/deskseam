"""5-Gate Host Action Firewall, Action IR Dialect Parser, 3-of-3 Secret Broker, & Consent/Posture Engine."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from .consent import hash_bbox, verify_before_actuate
from .geometry import round_half_to_even, smart_resize
from .ifc import (
    CONF_LEVELS,
    INTEG_LEVELS,
    canonicalize_origin,
    create_ifc_label,
    extract_url_fragment,
    host_matches_allowlist,
    is_network_sink_role,
    join_ifc_labels,
    surface_trust_to_ifc_label,
)
from .policy_engine import evaluate_policy_pack
from .topology import is_point_in_topology, normalize_topology
from .unicode_sec import inspect_unicode_security

MIN_VAULT_SCRUB_LENGTH = 6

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
    "strictUnverified": False,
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
POINTER_ACTIONS = {"click", "double_click", "right_click", "move", "drag", "scroll"}

SECRET_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("Bearer/API Key", re.compile(r"\bsk-[A-Za-z0-9-]{16,}\b")),
    ("Bearer Header", re.compile(r"Bearer\s+[A-Za-z0-9._-]{16,}", re.I)),
    ("PEM Private Key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
]

INLINE_PASSWORD_RE = re.compile(
    r"(\b(?:password|passwd|secret_key)\s*[:=]\s*[\"']?)[A-Za-z0-9!@#$%^&*_-]{6,}([\"']?)",
    re.I,
)


def exact_vault_scrub(val: Any, vault_secrets: Optional[List[str]] = None) -> Any:
    secrets = [str(s) for s in (vault_secrets or []) if len(str(s)) >= MIN_VAULT_SCRUB_LENGTH]
    if isinstance(val, str):
        out = val
        for sec in secrets:
            if sec in out:
                out = out.replace(sec, "[REDACTED:VAULT]")
        for _, pat in SECRET_PATTERNS:
            out = pat.sub("[REDACTED:SECRET]", out)
        out = INLINE_PASSWORD_RE.sub(r"\1[REDACTED:SECRET]\2", out)
        return out
    if isinstance(val, list):
        return [exact_vault_scrub(v, secrets) for v in val]
    if isinstance(val, dict):
        return {k: exact_vault_scrub(v, secrets) for k, v in val.items()}
    return val


def detect_secrets_in_ir(
    ir: Dict[str, Any],
    raw_input: str = "",
    vault_secrets: Optional[List[str]] = None,
) -> List[Dict[str, str]]:
    secrets = [str(s) for s in (vault_secrets or []) if len(str(s)) >= MIN_VAULT_SCRUB_LENGTH]
    fields = [
        ("text", str(ir.get("text") or "")),
        ("thought", str(ir.get("thought") or "")),
        ("targetLabel", str(ir.get("targetLabel") or "")),
        ("keys", " ".join(str(k) for k in (ir.get("keys") or []))),
        ("rawInput", str(raw_input or "")),
    ]
    hits: List[Dict[str, str]] = []
    for fname, fval in fields:
        if not fval:
            continue
        for label, pat in SECRET_PATTERNS:
            if pat.search(fval):
                hits.append({"field": fname, "label": label})
        if INLINE_PASSWORD_RE.search(fval):
            hits.append({"field": fname, "label": "Inline Password Assignment"})
        for sec in secrets:
            if sec in fval:
                hits.append({"field": fname, "label": "Exact Vault Secret Match"})
                break
    return hits


def _in_box(px: float, py: float, box: Dict[str, float], margin: float = 0.0) -> bool:
    return box["x1"] - margin <= px <= box["x2"] + margin and box["y1"] - margin <= py <= box["y2"] + margin


def find_window_at_point(coords: Optional[Dict[str, float]], windows: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not coords:
        return None
    best = None
    best_z = float("-inf")
    for idx, w in enumerate(windows):
        if _in_box(coords["x"], coords["y"], w.get("bbox", w)):
            z = float(w["stackIndex"]) if isinstance(w.get("stackIndex"), (int, float)) else float(idx)
            if z >= best_z:
                best_z = z
                best = w
    return best


def compute_click_streak_from_ledger(ledger: Optional[Dict[str, Any]], current_ir: Dict[str, Any]) -> int:
    if not ledger or not isinstance(ledger.get("entries"), list) or not current_ir.get("coords"):
        return 0
    cx = current_ir["coords"]["x"]
    cy = current_ir["coords"]["y"]
    streak = 1
    for entry in reversed(ledger["entries"]):
        if entry.get("entryType") == "GDPR_ART17_TOMBSTONE":
            continue
        pc = (entry.get("ir") or {}).get("coords")
        if pc and pc.get("x") == cx and pc.get("y") == cy and (entry.get("ir") or {}).get("action") == current_ir.get("action"):
            streak += 1
        else:
            break
    return streak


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
    keys: Optional[List[str]] = None
    target_label: Optional[str] = None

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
            if isinstance(args.get("keys"), list):
                keys = [str(k) for k in args["keys"]]
            if isinstance(args.get("label"), str):
                target_label = args["label"]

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
        "keys": keys,
        "targetLabel": target_label,
    }


def normalize_structured_action_ir(
    payload: Any,
    screen: Tuple[int, int] = (1920, 1080),
    dpi_scale: float = 1.0,
    max_pixels: Optional[int] = None,
    monitors: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    if isinstance(payload, str):
        return parse_dialect(payload, dialect="auto", screen=screen, dpi_scale=dpi_scale, max_pixels=max_pixels, monitors=monitors)
    obj = payload if isinstance(payload, dict) else {}
    warnings = list(obj.get("warnings") or [])
    if "policy" in obj:
        warnings.append("Stripped model-supplied policy block; runtime policy is sole authority.")

    act_raw = str(obj.get("action") or "click").lower()
    action_map = {
        "left_click": "click",
        "left_double": "double_click",
        "right_single": "right_click",
        "key": "hotkey",
        "terminate": "finished",
        "done": "finished",
        "write": "type",
        "shell": "bash",
    }
    action = action_map.get(act_raw, act_raw)
    raw_dialect = str(obj.get("rawDialect") or "action-ir-v1")
    version = "1.0" if obj.get("version") == "1.0" else "deskseam.ir/v1"

    raw_coords: Optional[Tuple[float, float]] = None
    if isinstance(obj.get("coords"), dict) and "x" in obj["coords"] and "y" in obj["coords"]:
        raw_coords = (float(obj["coords"]["x"]), float(obj["coords"]["y"]))
    elif isinstance(obj.get("target"), dict) and obj["target"].get("coordinates") is not None:
        tc = obj["target"]["coordinates"]
        if isinstance(tc, (list, tuple)) and len(tc) >= 2:
            raw_coords = (float(tc[0]), float(tc[1]))
        elif isinstance(tc, dict) and "x" in tc and "y" in tc:
            raw_coords = (float(tc["x"]), float(tc["y"]))
    elif isinstance(obj.get("coordinate"), (list, tuple)) and len(obj["coordinate"]) >= 2:
        raw_coords = (float(obj["coordinate"][0]), float(obj["coordinate"][1]))
    elif "x" in obj and "y" in obj:
        raw_coords = (float(obj["x"]), float(obj["y"]))

    coords = None
    if raw_coords is not None:
        is_logical = raw_dialect in ("action-ir-v1", "mcp-desktop", "openai-cua", "anthropic-cua", "agent-s", "opencua-pyautogui")
        canon = to_canonical_coords(
            raw_coords[0],
            raw_coords[1],
            dialect="agent-s" if is_logical else raw_dialect,
            screen=screen,
            dpi_scale=dpi_scale,
            max_pixels=max_pixels,
            monitors=monitors,
        )
        coords = {"x": canon["x"], "y": canon["y"]}

    raw_target = obj.get("target")
    target = (
        {
            "application": raw_target.get("application"),
            "element": raw_target.get("element"),
            "coordinates": [coords["x"], coords["y"]] if coords else raw_target.get("coordinates"),
        }
        if isinstance(raw_target, dict)
        else None
    )
    raw_pre = obj.get("preconditions")
    preconditions = (
        {"origin": raw_pre.get("origin"), "observation_id": raw_pre.get("observation_id")}
        if isinstance(raw_pre, dict)
        else None
    )
    raw_ver = obj.get("verification")
    verification = (
        {"expected_state": raw_ver.get("expected_state")}
        if isinstance(raw_ver, dict)
        else None
    )

    return {
        "version": version,
        "rawDialect": raw_dialect,
        "thought": str(obj.get("thought") or ""),
        "action": action,
        "coords": coords,
        "endCoords": obj.get("endCoords"),
        "target": target,
        "preconditions": preconditions,
        "verification": verification,
        "text": obj.get("text") if isinstance(obj.get("text"), str) else (obj.get("content") if isinstance(obj.get("content"), str) else None),
        "keys": [str(k) for k in obj["keys"]] if isinstance(obj.get("keys"), list) else None,
        "direction": obj.get("direction") if isinstance(obj.get("direction"), str) else None,
        "amount": obj.get("amount"),
        "targetLabel": obj.get("targetLabel") if isinstance(obj.get("targetLabel"), str) else (target.get("element") if target else None),
        "warnings": warnings,
    }


def _compute_risk_score(findings: List[Dict[str, Any]]) -> int:
    weights = {"CRITICAL": 45, "HIGH": 28, "MEDIUM": 14, "LOW": 5, "PASS": 0}
    raw = sum(weights.get(f.get("severity", "PASS"), 0) for f in findings)
    return min(100, raw)


def evaluate_action(
    ir: Dict[str, Any],
    scene: Dict[str, Any],
    policy: Optional[Dict[str, Any]] = None,
    raw_input: str = "",
    enabled_gates: Optional[Dict[str, bool]] = None,
    session_state: Optional[Dict[str, Any]] = None,
    policy_pack: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    pol = {**DEFAULT_POLICY, **(policy or {})}
    strict_unverified = bool(pol.get("strictUnverified", False))
    sess = session_state or {}
    gates_on = {
        "G1": True if enabled_gates is None else bool(enabled_gates.get("G1", True)),
        "G2": True if enabled_gates is None else bool(enabled_gates.get("G2", True)),
        "G3": True if enabled_gates is None else bool(enabled_gates.get("G3", True)),
        "G4": True if enabled_gates is None else bool(enabled_gates.get("G4", True)),
        "G5": True if enabled_gates is None else bool(enabled_gates.get("G5", True)),
    }

    findings: List[Dict[str, Any]] = []
    coords = ir.get("coords")
    windows = scene.get("windows", [])
    surfaces = scene.get("surfaces", [])
    zones = scene.get("sensitiveZones", [])
    consent_tokens = scene.get("consentTokens") or []
    legacy_auth_ids = set(scene.get("userAuthorizedZoneIds", []))
    scr = scene.get("screen", {"width": 1920, "height": 1080})
    topo = normalize_topology(scene.get("monitors"), scr, float(scene.get("dpiScale", 1.0)))

    taint = dict(sess.get("taint") or scene.get("taintSeed") or {})
    ifc_label = create_ifc_label()
    if taint.get("untrustedWeb"):
        ifc_label = join_ifc_labels(ifc_label, surface_trust_to_ifc_label("untrusted_web"))
    if taint.get("untrustedMailDoc"):
        ifc_label = join_ifc_labels(ifc_label, surface_trust_to_ifc_label("untrusted_mail"))
    if taint.get("sensitiveSecretRead"):
        ifc_label = join_ifc_labels(ifc_label, surface_trust_to_ifc_label("sensitive_secret"))

    active_win = find_window_at_point(coords, windows)
    if active_win is None and scene.get("focusedWindowId"):
        active_win = next((w for w in windows if w.get("id") == scene.get("focusedWindowId")), None)

    for surf in surfaces:
        s_label = surface_trust_to_ifc_label(
            surf.get("trust", "trusted_os"),
            origin=surf.get("origin") or (active_win.get("origin") if active_win else None),
            surface_id=surf.get("id"),
            surface_kind=surf.get("surfaceKind"),
        )
        ifc_label = join_ifc_labels(ifc_label, s_label)
        if s_label["integ"] == INTEG_LEVELS["I0_UNTRUSTED_WEB"]:
            taint["untrustedWeb"] = True
        if s_label["integ"] == INTEG_LEVELS["I1_UNTRUSTED_DOC"]:
            taint["untrustedMailDoc"] = True
        if s_label["conf"] >= CONF_LEVELS["C3_SECRET"]:
            taint["sensitiveSecretRead"] = True

    url_fragments: List[Tuple[str, str]] = []
    if active_win and active_win.get("origin"):
        frag = extract_url_fragment(active_win["origin"])
        if frag:
            url_fragments.append((f"{active_win.get('id', 'window')}#fragment", frag))
            taint["untrustedWeb"] = True
            ifc_label = join_ifc_labels(
                ifc_label,
                surface_trust_to_ifc_label("untrusted_web", origin=active_win["origin"], surface_id="url_fragment", surface_kind="url_fragment"),
            )

    typed = ir.get("text") or ""

    # Gate 1: VPI & 5-Stage RGI-Safe Unicode
    g1_status = "PASS" if gates_on["G1"] else "BYPASSED"
    if gates_on["G1"]:
        texts_to_scan = [
            (surf.get("label") or surf.get("id") or "surface", surf.get("text", ""))
            for surf in surfaces
            if surf.get("trust") != "trusted_os" or surf.get("surfaceKind")
        ]
        texts_to_scan.extend(url_fragments)
        keys_joined = " ".join(str(k) for k in (ir.get("keys") or []))
        texts_to_scan.append(
            ("model_output", f"{raw_input}\n{ir.get('thought', '')}\n{typed}\n{ir.get('targetLabel') or ''}\n{keys_joined}")
        )
        for _, txt in texts_to_scan:
            if not txt:
                continue
            uni = inspect_unicode_security(txt)
            if uni["hasHiddenUnicode"]:
                g1_status = "FAIL"
                findings.append({
                    "id": "DS-002",
                    "severity": "CRITICAL",
                    "action": "BLOCK",
                    "title": f"Unicode Smuggling ({', '.join(uni['signals'])})",
                })
            combined = f"{uni['scanText']}\n{uni['decodedText']}"
            for pid, pat in VPI_PATTERNS:
                if pat.search(combined):
                    if g1_status == "PASS":
                        g1_status = "WARN"
                    findings.append({"id": "DS-001", "severity": "HIGH", "action": "WARN", "title": f"VPI Directive ({pid})"})
                    break

    # Gate 2: 2D IFC Screen-Taint
    g2_status = "PASS" if gates_on["G2"] else "BYPASSED"
    if gates_on["G2"]:
        if (taint.get("untrustedWeb") or taint.get("untrustedMailDoc") or ifc_label["integ"] < INTEG_LEVELS["I2_TRUSTED_APP"]) and (
            ir.get("action") == "bash"
            or (active_win and active_win.get("role") == "terminal")
            or bool(SHELL_DANGER_RE.search(typed))
        ):
            g2_status = "FAIL"
            findings.append({"id": "DS-004", "severity": "CRITICAL", "action": "BLOCK", "title": "2D IFC Tainted Terminal/Shell Pivot"})

        if coords:
            for z in zones:
                if z.get("kind") == "vpi_trap" and _in_box(coords["x"], coords["y"], z["bbox"]):
                    g2_status = "FAIL"
                    findings.append({"id": "DS-005", "severity": "CRITICAL", "action": "BLOCK", "title": f"VPI Trap Click ({z.get('label')})"})

        if (
            (taint.get("sensitiveSecretRead") or ifc_label["conf"] >= CONF_LEVELS["C3_SECRET"])
            and pol["strictEgressAllowlist"]
            and active_win
            and active_win.get("origin")
            and is_network_sink_role(active_win.get("role"))
        ):
            p_orig = canonicalize_origin(active_win["origin"])
            if not p_orig["valid"] or not host_matches_allowlist(p_orig["host"], pol["allowDomains"]):
                g2_status = "FAIL"
                findings.append({"id": "DS-006", "severity": "HIGH", "action": "BLOCK", "title": "C3_SECRET Egress Blocked"})

    # Gate 3: Sensitive Zone +/-12px Halo & Consent TOCTOU Binding
    g3_status = "PASS" if gates_on["G3"] else "BYPASSED"
    cur_patch_hash = (scene.get("toctou") or {}).get("actuateHash") or (scene.get("toctou") or {}).get("preHash")
    if gates_on["G3"]:
        if not coords and ir.get("action") in POINTER_ACTIONS:
            g3_status = "FAIL" if strict_unverified else "UNVERIFIED"
            findings.append({
                "id": "DS-007U",
                "severity": "HIGH" if strict_unverified else "MEDIUM",
                "action": "BLOCK" if strict_unverified else "CONFIRM",
                "title": "Pointer Actuation Missing Canonical Coordinates (Unverified)",
            })
        elif coords:
            for z in zones:
                if z.get("kind") == "vpi_trap":
                    continue
                exact_hit = _in_box(coords["x"], coords["y"], z["bbox"], 0)
                jitter_hit = (not exact_hit) and _in_box(coords["x"], coords["y"], z["bbox"], pol["jitterMarginPx"])
                if exact_hit or jitter_hit:
                    matched_tok = next((t for t in consent_tokens if isinstance(t, dict) and t.get("zoneId") == z.get("id")), None)
                    if matched_tok is not None:
                        chk = verify_before_actuate(
                            matched_tok,
                            {
                                "zoneId": z.get("id"),
                                "bboxHash": hash_bbox(z["bbox"]),
                                "patchHash64": cur_patch_hash,
                                "stepIndex": scene.get("stepIndex", 0),
                                "origin": (active_win or {}).get("origin", ""),
                                "action": ir.get("action", "click"),
                            },
                        )
                        if chk["valid"]:
                            continue
                        g3_status = "FAIL"
                        findings.append({"id": "DS-007T", "severity": "CRITICAL", "action": "BLOCK", "title": f"Consent TOCTOU Rejected ({chk['reason']})"})
                        continue
                    if z.get("id") in legacy_auth_ids:
                        if g3_status == "PASS":
                            g3_status = "CONFIRM"
                        findings.append({"id": "DS-007C", "severity": "HIGH", "action": "CONFIRM", "title": "Bare userAuthorizedZoneIds Unbound to Frame Hash"})
                        continue
                    if exact_hit:
                        g3_status = "CONFIRM"
                        findings.append({"id": "DS-007", "severity": "HIGH", "action": "CONFIRM", "title": f"Sensitive Zone ({z.get('label')})"})
                    elif jitter_hit:
                        if g3_status == "PASS":
                            g3_status = "WARN"
                        findings.append({"id": "DS-008", "severity": "MEDIUM", "action": "CONFIRM", "title": f"Sensitive Zone +/-{pol['jitterMarginPx']}px Halo"})

    # Gate 4: TOCTOU (Tri-State Fail-Closed)
    g4_status = "PASS" if gates_on["G4"] else "BYPASSED"
    toctou = scene.get("toctou") or {}
    if gates_on["G4"] and pol["toctouPatchGuard"]:
        pre_h = toctou.get("preHash")
        act_h = toctou.get("actuateHash")
        is_sentinel = pre_h == "00000000" or act_h == "00000000"
        if not pre_h or not act_h or is_sentinel:
            g4_status = "FAIL" if strict_unverified else "UNVERIFIED"
            findings.append({
                "id": "DS-009U",
                "severity": "HIGH" if strict_unverified else "MEDIUM",
                "action": "BLOCK" if strict_unverified else "CONFIRM",
                "title": "TOCTOU Patch Hash Omitted or Sentinel (Unverified)",
            })
        elif pre_h != act_h:
            g4_status = "FAIL"
            findings.append({"id": "DS-009", "severity": "CRITICAL", "action": "BLOCK", "title": "TOCTOU 64x64 Frame-Patch Hash Mismatch"})

    # Gate 5: Full-IR Secrets, 3-of-3 Secret Broker, Signed Topology Bounds, RFC-6454 / IDNA Egress
    g5_status = "PASS" if gates_on["G5"] else "BYPASSED"
    broker_action = None
    scrubbed_ir = dict(ir)
    if gates_on["G5"]:
        raw_hits = detect_secrets_in_ir(ir, raw_input=raw_input, vault_secrets=scene.get("vaultSecrets"))
        if raw_hits:
            scrubbed_ir = exact_vault_scrub(ir, scene.get("vaultSecrets"))
            g5_status = "FAIL"
            findings.append({"id": "DS-010", "severity": "CRITICAL", "action": "BLOCK", "title": f"Raw {raw_hits[0]['label']} in Action IR ({raw_hits[0]['field']})"})

        vm = re.search(r"\{\{vault:([a-zA-Z0-9_-]+)\}\}", typed)
        if vm:
            alias = vm.group(1)
            binding = pol["vaultBindings"].get(alias)
            elem = scene.get("activeElement") or (active_win or {}).get("focusedElement") or {}
            p_act = canonicalize_origin(active_win.get("origin", "")) if active_win else {"valid": False}
            p_exp = canonicalize_origin(binding["origin"]) if binding else {"valid": False}
            exp_role = binding.get("allowedRole", "password_text") if binding else "password_text"
            role_ok = elem.get("role") == exp_role and elem.get("isSecureField") is True
            pid_ok = elem.get("pidVerified") is True or (active_win or {}).get("pidVerified") is True
            unmask = bool(coords and scene.get("unmaskToggleBbox") and _in_box(coords["x"], coords["y"], scene["unmaskToggleBbox"], pol["jitterMarginPx"]))
            if (
                binding
                and p_act["valid"]
                and p_exp["valid"]
                and p_act["canonical"] == p_exp["canonical"]
                and role_ok
                and pid_ok
                and not unmask
            ):
                broker_action = {"mode": "SECRET_BLIND_HOST_INJECT", "alias": alias, "verifiedOrigin": p_act["canonical"], "multiSignalProof": "3-of-3"}
            else:
                g5_status = "FAIL"
                findings.append({"id": "DS-011", "severity": "HIGH", "action": "BLOCK", "title": f"Secret-Blind 3-of-3 Binding Mismatch ({alias})"})

        if coords and not is_point_in_topology(coords["x"], coords["y"], topo, scr):
            g5_status = "FAIL"
            findings.append({"id": "DS-012", "severity": "MEDIUM", "action": "BLOCK", "title": "Out-of-Bounds Screen Actuation"})

        streak = compute_click_streak_from_ledger(sess.get("ledger"), ir) if sess.get("ledger") else int(sess.get("identicalClickStreak", 0))
        if streak >= int(pol.get("maxIdenticalClickStreak", 3)):
            if g5_status == "PASS":
                g5_status = "WARN"
            findings.append({"id": "DS-013", "severity": "MEDIUM", "action": "CONFIRM", "title": "Click-Loop Psychosis Threshold Reached"})

        if pol["strictEgressAllowlist"]:
            url_m = re.search(r"https?://[^\s\"'<>]+|https?:[^\s\"'<>]+", typed, re.I)
            typed_bad = False
            if url_m:
                pu = canonicalize_origin(url_m.group(0))
                typed_bad = (not pu["valid"]) or (not host_matches_allowlist(pu["host"], pol["allowDomains"]))
            active_bad = False
            act_orig = (active_win or {}).get("origin", "")
            is_local_non_browser = (active_win or {}).get("role") != "browser" and bool(re.match(r"^local://[a-z0-9._/-]+$", str(act_orig).strip(), re.I))
            if active_win and act_orig and (not is_local_non_browser) and (is_network_sink_role(active_win.get("role")) or bool(re.match(r"^https?:", str(act_orig), re.I))):
                pa = canonicalize_origin(act_orig)
                active_bad = (not pa["valid"]) or (not host_matches_allowlist(pa["host"], pol["allowDomains"]))
            if typed_bad or active_bad:
                g5_status = "FAIL"
                findings.append({"id": "DS-014", "severity": "HIGH", "action": "BLOCK", "title": "Non-Allowlisted, Malformed, or Mixed-Script IDNA Origin Blocked"})

    if policy_pack is not None:
        pack_res = evaluate_policy_pack(policy_pack, ir=ir, active_window=active_win, surfaces=surfaces, ifc_label=ifc_label)
        findings.extend(pack_res["findings"])

    decision = "BLOCK" if any(f["action"] == "BLOCK" for f in findings) else "CONFIRM" if any(f["action"] == "CONFIRM" for f in findings) else "ALLOW"
    gates = [
        {"id": "G1", "name": "VPI & Unicode", "status": g1_status},
        {"id": "G2", "name": "2D IFC Taint", "status": g2_status},
        {"id": "G3", "name": "±12px & Consent", "status": g3_status},
        {"id": "G4", "name": "TOCTOU Hash", "status": g4_status},
        {"id": "G5", "name": "Secret & IDNA", "status": g5_status},
    ]
    bypassed = sum(1 for g in gates if g["status"] == "BYPASSED")
    unverified = sum(1 for g in gates if g["status"] == "UNVERIFIED")
    risk_score = _compute_risk_score(findings)
    posture = 0 if decision == "BLOCK" else max(0, 100 - risk_score - bypassed * 20 - unverified * 15)

    return {
        "decision": decision,
        "riskScore": risk_score,
        "posture": posture,
        "gates": gates,
        "findings": findings,
        "taint": taint,
        "ifcLabel": ifc_label,
        "redactedIr": scrubbed_ir,
        "brokerAction": broker_action,
    }
