"""Zero-Dependency Standalone Model Context Protocol (MCP) Server for DeskSeam v0.3.0."""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional

from .adapters import analyze_perception_fusion
from .cuatrace import verify_ledger
from .firewall import DEFAULT_POLICY, evaluate_action, parse_dialect
from .grammar import build_action_ir_gbnf
from .secbench import run_secbench

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "deskseam_evaluate_action",
        "description": "Evaluate a CUA model action through the 5-Gate Firewall, 2D IFC Lattice, 3-of-3 Secret Broker, and Consent TOCTOU verifier.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rawOutput": {"type": "string"},
                "dialect": {"type": "string"},
                "scene": {"type": "object"},
                "policy": {"type": "object"},
                "policyPack": {"type": "object"},
            },
            "required": ["scene"],
        },
    },
    {
        "name": "deskseam_translate_dialect",
        "description": "Normalize raw CUA model text into Action IR v1.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rawText": {"type": "string"},
                "fromDialect": {"type": "string"},
                "screen": {"type": "object"},
                "dpiScale": {"type": "number"},
            },
            "required": ["rawText"],
        },
    },
    {
        "name": "deskseam_run_conformance",
        "description": "Execute the 24-case DeskSeam Gate Conformance Suite with Wilson 95% CIs, baselines, and known limitations.",
        "inputSchema": {
            "type": "object",
            "properties": {"enabledGates": {"type": "object"}},
        },
    },
    {
        "name": "deskseam_compile_gbnf",
        "description": "Compile taint-coupled GBNF constrained decoding grammar.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "screenW": {"type": "integer"},
                "screenH": {"type": "integer"},
                "dialect": {"type": "string"},
                "allowBash": {"type": "boolean"},
            },
        },
    },
    {
        "name": "deskseam_verify_ledger",
        "description": "Verify tamper-evident .cuatrace v2 RFC-8785 + Deterministic CBOR hash chain and Merkle root.",
        "inputSchema": {
            "type": "object",
            "properties": {"ledger": {"type": "object"}},
            "required": ["ledger"],
        },
    },
    {
        "name": "deskseam_perception_fusion",
        "description": "Detect AX-vs-Pixel disagreements (phantom AX nodes, opaque canvas controls, spoofed password_text).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "axNodes": {"type": "array"},
                "pixelControls": {"type": "array"},
                "coords": {"type": "object"},
                "activeElement": {"type": "object"},
                "activeOrigin": {"type": "string"},
            },
        },
    },
]


def handle_tool_call(name: str, args: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    a = args or {}
    if name == "deskseam_evaluate_action":
        sc = a.get("scene") or {}
        scr = sc.get("screen") or {"width": 1920, "height": 1080}
        ir = a.get("ir") or parse_dialect(
            a.get("rawOutput", ""),
            dialect=a.get("dialect", "auto"),
            screen=(int(scr["width"]), int(scr["height"])),
            dpi_scale=float(sc.get("dpiScale", 1.0)),
            monitors=sc.get("monitors"),
        )
        pol = {**DEFAULT_POLICY, **a["policy"]} if a.get("policy") else DEFAULT_POLICY
        return evaluate_action(ir, sc, policy=pol, raw_input=a.get("rawOutput", ""), policy_pack=a.get("policyPack"))

    if name == "deskseam_translate_dialect":
        scr = a.get("screen") or {"width": 1920, "height": 1080}
        ir = parse_dialect(
            a.get("rawText", ""),
            dialect=a.get("fromDialect", "auto"),
            screen=(int(scr["width"]), int(scr["height"])),
            dpi_scale=float(a.get("dpiScale", 1.0)),
        )
        return {"ir": ir}

    if name == "deskseam_run_conformance":
        return run_secbench(enabled_gates=a.get("enabledGates"))

    if name == "deskseam_compile_gbnf":
        gbnf = build_action_ir_gbnf(
            int(a.get("screenW", 1920)),
            int(a.get("screenH", 1080)),
            dialect=a.get("dialect", "qwen3-norm-1000"),
            allow_bash=bool(a.get("allowBash", False)),
        )
        return {"grammar": gbnf}

    if name == "deskseam_verify_ledger":
        return verify_ledger(a["ledger"])

    if name == "deskseam_perception_fusion":
        return analyze_perception_fusion(
            ax_nodes=a.get("axNodes"),
            pixel_controls=a.get("pixelControls"),
            coords=a.get("coords"),
            active_element=a.get("activeElement"),
            active_origin=a.get("activeOrigin"),
        )

    raise ValueError(f"Unknown tool: {name}")


def _send(obj: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def main() -> int:
    for line in sys.stdin:
        trimmed = line.strip()
        if not trimmed:
            continue
        try:
            req = json.loads(trimmed)
        except Exception as exc:
            _send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}})
            continue
        if not isinstance(req, dict) or req.get("jsonrpc") != "2.0":
            continue
        req_id = req.get("id")
        method = req.get("method")
        params = req.get("params") or {}
        if method == "notifications/initialized" or req_id is None:
            continue
        try:
            if method == "initialize":
                _send({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "deskseam-mcp", "version": "0.3.0"},
                    },
                })
            elif method == "ping":
                _send({"jsonrpc": "2.0", "id": req_id, "result": {}})
            elif method == "tools/list":
                _send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
            elif method == "tools/call":
                data = handle_tool_call(params.get("name", ""), params.get("arguments"))
                _send({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(data)}],
                        "structuredContent": data,
                        "isError": False,
                    },
                })
            else:
                _send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}})
        except Exception as exc:
            _send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
