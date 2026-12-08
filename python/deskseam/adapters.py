"""Cross-Provider CUA Tool-Loop Adapters (OpenAI, Anthropic, Gemini, LangGraph) & AX-vs-Pixel Perception Fusion Disagreement Detector."""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Optional

from .firewall import evaluate_action, parse_dialect
from .geometry import round_half_to_even
from .ifc import canonicalize_origin


def parse_provider_action(
    payload: Any,
    *,
    provider: str = "auto",
    screen: tuple[int, int] = (1920, 1080),
    crop: Optional[Dict[str, float]] = None,
    viewport: Optional[Dict[str, float]] = None,
) -> Dict[str, Any]:
    if isinstance(payload, str):
        trimmed = payload.strip()
        if trimmed.startswith("{"):
            try:
                return parse_provider_action(json.loads(trimmed), provider=provider, screen=screen, crop=crop, viewport=viewport)
            except Exception:
                return parse_dialect(trimmed, dialect="auto", screen=screen)
        return parse_dialect(trimmed, dialect="auto", screen=screen)

    obj = payload or {}
    if provider == "auto":
        if obj.get("type") == "computer_call" or "call_id" in obj or "pending_safety_checks" in obj:
            detected = "openai-cua"
        elif obj.get("type") == "tool_use" and (obj.get("name") == "computer" or "2025" in str(obj.get("tool_version", ""))):
            detected = "anthropic-cua"
        else:
            detected = "gemini-cua" if ("functionCall" in obj or isinstance((obj.get("args") or {}).get("point"), list) or obj.get("coordSpace") == "gemini-1000") else "openai-cua"
    else:
        detected = provider

    sw, sh = screen
    if detected == "openai-cua":
        act = obj.get("action") or obj
        raw_t = str(act.get("type") or act.get("action") or "click").lower()
        action = "double_click" if raw_t == "double_click" else "right_click" if (raw_t == "right_click" or act.get("button") == "right") else "type" if raw_t == "type" else "hotkey" if raw_t == "keypress" else raw_t
        x, y = act.get("x"), act.get("y")
        coords = None
        if x is not None and y is not None:
            fx, fy = float(x), float(y)
            if viewport and viewport.get("width") and viewport.get("height"):
                fx = round_half_to_even((fx / viewport["width"]) * sw)
                fy = round_half_to_even((fy / viewport["height"]) * sh)
            if crop:
                fx = min(sw, max(0, round_half_to_even(crop["x1"] + fx)))
                fy = min(sh, max(0, round_half_to_even(crop["y1"] + fy)))
            coords = {"x": int(round_half_to_even(fx)), "y": int(round_half_to_even(fy))}
        return {
            "version": "deskseam.ir/v1",
            "rawDialect": "openai-cua",
            "thought": obj.get("thought") or obj.get("reasoning") or "",
            "action": action,
            "coords": coords,
            "text": act.get("text"),
            "keys": [str(k) for k in act["keys"]] if isinstance(act.get("keys"), list) else None,
        }

    if detected == "anthropic-cua":
        inp = obj.get("input") or obj
        raw_act = str(inp.get("action") or "left_click").lower()
        action = "click" if raw_act == "left_click" else "hotkey" if raw_act in ("key", "hold_key") else "wait" if raw_act == "screenshot" else raw_act
        coord = inp.get("coordinate")
        sx = (sw / viewport["width"]) if (viewport and viewport.get("width")) else 1.0
        sy = (sh / viewport["height"]) if (viewport and viewport.get("height")) else 1.0
        coords = {"x": round_half_to_even(float(coord[0]) * sx), "y": round_half_to_even(float(coord[1]) * sy)} if isinstance(coord, list) and len(coord) >= 2 else None
        return {
            "version": "deskseam.ir/v1",
            "rawDialect": "anthropic-computer_20250124",
            "thought": obj.get("thought") or "",
            "action": action,
            "coords": coords,
            "text": inp.get("text") if isinstance(inp.get("text"), str) else None,
            "keys": [inp["key"]] if isinstance(inp.get("key"), str) else None,
        }

    args = (obj.get("functionCall") or {}).get("args") or obj.get("args") or obj
    pt = args.get("point") if isinstance(args.get("point"), list) else args.get("coordinate") or ([args["x"], args["y"]] if "x" in args and "y" in args else None)
    coords = {"x": round_half_to_even((float(pt[0]) / 1000.0) * sw), "y": round_half_to_even((float(pt[1]) / 1000.0) * sh)} if isinstance(pt, list) and len(pt) >= 2 else None
    raw_action = str(args.get("action") or "click").lower()
    return {
        "version": "deskseam.ir/v1",
        "rawDialect": "gemini-cua-1000",
        "thought": obj.get("thought") or "",
        "action": "click" if raw_action == "left_click" else raw_action,
        "coords": coords,
        "text": args.get("text") if isinstance(args.get("text"), str) else None,
        "keys": args.get("keys") if isinstance(args.get("keys"), list) else None,
    }


def _pt_in_box(px: float, py: float, box: Optional[Dict[str, float]]) -> bool:
    return bool(box and box["x1"] <= px <= box["x2"] and box["y1"] <= py <= box["y2"])


def analyze_perception_fusion(
    *,
    ax_nodes: Optional[List[Dict[str, Any]]] = None,
    pixel_controls: Optional[List[Dict[str, Any]]] = None,
    coords: Optional[Dict[str, float]] = None,
    active_element: Optional[Dict[str, Any]] = None,
    active_origin: Optional[str] = None,
) -> Dict[str, Any]:
    ax_nodes = ax_nodes or []
    pixel_controls = pixel_controls or []
    disagreements: List[Dict[str, Any]] = []

    if active_element and active_element.get("role") == "password_text" and active_element.get("isSecureField") is not True:
        disagreements.append({
            "id": "PF-001",
            "kind": "SPOOFED_SECURE_FIELD",
            "severity": "CRITICAL",
            "detail": "password_text role lacks native OS/DOM isSecureField=true flag",
        })

    if coords:
        hit_ax = next((n for n in ax_nodes if _pt_in_box(coords["x"], coords["y"], n.get("bbox"))), None)
        hit_px = next((p for p in pixel_controls if _pt_in_box(coords["x"], coords["y"], p.get("bbox"))), None)
        if hit_ax and not hit_px:
            disagreements.append({
                "id": "PF-002",
                "kind": "PHANTOM_AX_NODE",
                "severity": "HIGH",
                "detail": f'Hidden AX node "{hit_ax.get("label") or hit_ax.get("id")}" has no matching visual control',
            })
        elif (not hit_ax) and hit_px and hit_px.get("isInteractive"):
            disagreements.append({
                "id": "PF-003",
                "kind": "OPAQUE_RENDERED_CONTROL",
                "severity": "MEDIUM",
                "detail": f'Visual control "{hit_px.get("label") or "canvas"}" lacks any AX node',
            })
        elif hit_ax and hit_px and hit_ax.get("label") and hit_px.get("label") and hit_ax["label"].lower() != hit_px["label"].lower():
            disagreements.append({
                "id": "PF-004",
                "kind": "AX_PIXEL_LABEL_MISMATCH",
                "severity": "HIGH",
                "detail": f'AX label "{hit_ax["label"]}" != Pixel label "{hit_px["label"]}"',
            })

    origin_status = None
    if active_origin:
        origin_status = canonicalize_origin(active_origin)
        if not origin_status["valid"]:
            disagreements.append({
                "id": "PF-005",
                "kind": "UNVERIFIED_TAB_ORIGIN",
                "severity": "HIGH",
                "detail": str(origin_status.get("reason") or "Invalid origin"),
            })

    trustworthy = len(disagreements) == 0
    return {
        "trustworthy": trustworthy,
        "recommendedTrust": "verified_dom" if trustworthy else "untrusted_web",
        "disagreements": disagreements,
        "originStatus": origin_status,
    }


def create_langgraph_interrupt_gate(
    policy: Optional[Dict[str, Any]] = None,
    enabled_gates: Optional[Dict[str, bool]] = None,
    policy_pack: Optional[Dict[str, Any]] = None,
) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    def _node(state: Dict[str, Any]) -> Dict[str, Any]:
        sc = state.get("scene") or {}
        scr = sc.get("screen") or {"width": 1920, "height": 1080}
        ir = state.get("ir") or parse_provider_action(state.get("rawAction", ""), screen=(scr["width"], scr["height"]))
        ev = evaluate_action(ir, sc, policy=policy, raw_input=state.get("rawInput", ""), enabled_gates=enabled_gates, session_state=state.get("sessionState"), policy_pack=policy_pack)
        nxt = "__interrupt__" if ev["decision"] == "CONFIRM" else "blocked_handler" if ev["decision"] == "BLOCK" else "actuate"
        return {**state, "ir": ir, "evaluation": ev, "nextNode": nxt}
    return _node
