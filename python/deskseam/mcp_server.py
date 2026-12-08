"""Zero-Dependency Standalone Model Context Protocol (MCP) Server for DeskSeam v0.4.0.

Supports `--driver virtual|playwright|x11` (defaults to `virtual`) and exposes 12 standardized
`desktop_*` runtime control tools alongside the 6 `deskseam_*` verification tools (18 tools total).
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List, Optional

from .adapters import analyze_perception_fusion
from .consent import bind_consent
from .cuatrace import build_checkpoint_envelope, sha256_hex, verify_ledger
from .drivers import (
    LinuxWaylandDriver,
    LinuxX11Driver,
    MacOSAccessibilityDriver,
    PlaywrightBrowserDriver,
    VirtualFramebufferDriver,
    WindowsUIADriver,
    list_driver_matrix,
)
from .firewall import DEFAULT_POLICY, evaluate_action, parse_dialect
from .grammar import build_action_ir_gbnf
from .runner import DeskSeamController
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
    # ---- 12 Standardized Desktop Runtime MCP Tools ----
    {
        "name": "desktop_list_apps",
        "description": "Enumerate permitted windows/applications and their trusted host origins.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "desktop_observe",
        "description": "Capture trusted screen/browser state, real origin, frameHash, and patchHash64.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "desktop_get_elements",
        "description": "Read semantic accessibility / DOM interactive elements and secure field flags.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "desktop_click",
        "description": "Execute a policy-validated semantic element or calibrated coordinate click.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "x": {"type": "number"},
                "y": {"type": "number"},
                "element": {"type": "string"},
                "approvalToken": {"type": "object"},
            },
        },
    },
    {
        "name": "desktop_type",
        "description": "Enter authorized text after 5-gate firewall validation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "element": {"type": "string"},
                "x": {"type": "number"},
                "y": {"type": "number"},
            },
            "required": ["text"],
        },
    },
    {
        "name": "desktop_scroll",
        "description": "Scroll the target viewport/window.",
        "inputSchema": {
            "type": "object",
            "properties": {"dx": {"type": "number"}, "dy": {"type": "number"}},
        },
    },
    {
        "name": "desktop_wait",
        "description": "Wait for a bounded timeout or expected UI selector/state.",
        "inputSchema": {
            "type": "object",
            "properties": {"ms": {"type": "integer"}, "expected_state": {"type": "string"}},
        },
    },
    {
        "name": "desktop_verify",
        "description": "Verify post-actuation application/browser state.",
        "inputSchema": {
            "type": "object",
            "properties": {"expected_state": {"type": "string"}},
        },
    },
    {
        "name": "desktop_request_approval",
        "description": "Issue a one-shot cryptographic consent token bound to bboxHash, patchHash64, stepIndex, and origin.",
        "inputSchema": {
            "type": "object",
            "properties": {"zoneId": {"type": "string"}, "action": {"type": "string"}},
        },
    },
    {
        "name": "desktop_get_trace",
        "description": "Retrieve the redacted .cuatrace v2 ledger, verification result, and CBOR checkpoint envelope.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "desktop_stop",
        "description": "Trigger fail-closed emergency stop halting all subsequent actuation in this session.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "desktop_capabilities",
        "description": "Discover active driver capabilities, display topology, and hybrid execution support.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


class _DefaultVirtualSessionDriver:
    """Fast in-process virtual driver wrapping VirtualFramebufferDriver for zero-side-effect MCP defaults."""

    def __init__(self, width: int = 1280, height: int = 800) -> None:
        self._vfb = VirtualFramebufferDriver(width=width, height=height)
        self.width = width
        self.height = height
        self._obs_seq = 0
        self.last_state = "ready"
        self.origin = "https://github.com"

    def close(self) -> None:
        return None

    def capabilities(self):
        from .drivers.protocol import DriverCapability

        return DriverCapability(
            backend="virtual-framebuffer-py",
            supports_wayland_eis=False,
            supports_clipboard_preserve=True,
            monitors=[{"id": "disp-0", "x": 0, "y": 0, "width": self.width, "height": self.height, "primary": True, "dpiScale": 1.0}],
            driver_type="virtual",
            supports_semantic_dom=True,
            supports_ax_tree=True,
            supports_screenshot=True,
            supports_hybrid_execution=True,
        )

    def list_apps(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "win-browser",
                "app": "DeskSeam Virtual Desktop",
                "title": "seruken2/deskseam",
                "origin": self.origin,
                "role": "browser",
                "stackIndex": 0,
                "pidVerified": True,
                "bbox": {"x1": 0, "y1": 0, "x2": self.width, "y2": self.height},
            }
        ]

    def get_elements(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "btn-submit",
                "element": "Submit Report",
                "role": "button",
                "name": "Submit Report",
                "origin": self.origin,
                "isSecureField": False,
                "bbox": {"x1": 520, "y1": 310, "x2": 680, "y2": 356},
            },
            {
                "id": "btn-delete",
                "element": "Delete Repository",
                "role": "button",
                "name": "Delete Repository",
                "origin": self.origin,
                "isSecureField": False,
                "sensitiveZone": True,
                "bbox": {"x1": 980, "y1": 620, "x2": 1180, "y2": 672},
            },
        ]

    def capture_frame(self) -> Dict[str, Any]:
        h = sha256_hex(f"{self.origin}:{self.last_state}")[:16]
        return {"width": self.width, "height": self.height, "frameHash": h, "patchHash64": h, "origin": self.origin}

    def observe(self) -> Dict[str, Any]:
        self._obs_seq += 1
        frame = self.capture_frame()
        apps = self.list_apps()
        elements = self.get_elements()
        scene = {
            "id": f"virtual-obs-{self._obs_seq}",
            "screen": {"width": self.width, "height": self.height},
            "dpiScale": 1.0,
            "focusedWindowId": "win-browser",
            "windows": apps,
            "surfaces": [
                {
                    "id": "surface-main",
                    "title": "Primary Workspace",
                    "origin": self.origin,
                    "trust": "trusted_os",
                    "text": f"state={self.last_state}",
                    "bbox": {"x1": 0, "y1": 0, "x2": self.width, "y2": self.height},
                }
            ],
            "sensitiveZones": [
                {"id": el["id"], "label": el["name"], "kind": "danger", "bbox": el["bbox"]}
                for el in elements
                if el.get("sensitiveZone")
            ],
            "toctou": {"preHash": frame["patchHash64"], "actuateHash": frame["patchHash64"]},
        }
        return {
            "observation_id": f"obs-{self._obs_seq}",
            "origin": self.origin,
            "frameHash": frame["frameHash"],
            "patchHash64": frame["patchHash64"],
            "elements": elements,
            "scene": scene,
            "latency_ms": 0.5,
        }

    def click(self, x: Optional[int] = None, y: Optional[int] = None, element: Optional[str] = None, button: str = "left", count: int = 1) -> Dict[str, Any]:
        cx = int(x if x is not None else 600)
        cy = int(y if y is not None else 333)
        self._vfb.pointer_click(cx, cy)
        self.last_state = f"clicked:{element or f'{cx},{cy}'}"
        return {"executionPath": "virtual-hybrid", "coords": {"x": cx, "y": cy}, "element": element}

    def type_text(self, text: str, element: Optional[str] = None, x: Optional[int] = None, y: Optional[int] = None) -> Dict[str, Any]:
        self.last_state = f"typed:{str(text)[:32]}"
        return {"executionPath": "virtual-hybrid", "text": text, "element": element}

    def scroll(self, dx: int = 0, dy: int = 300) -> Dict[str, Any]:
        self.last_state = f"scrolled:{dy}"
        return {"executionPath": "virtual-wheel", "dx": dx, "dy": dy}

    def wait_for(self, ms: int = 100, expected_state: Optional[str] = None) -> Dict[str, Any]:
        self.last_state = f"waited:{ms}ms"
        return {"waitedMs": ms}

    def verify_state(self, expected_state: Optional[str] = None) -> Dict[str, Any]:
        ok = (not expected_state) or (str(expected_state) in self.last_state)
        return {"verified": ok, "detail": f"state={self.last_state}", "origin": self.origin}


def create_runtime_session(driver_kind: str = "virtual") -> Dict[str, Any]:
    if driver_kind == "playwright":
        driver = PlaywrightBrowserDriver()
    elif driver_kind == "x11":
        driver = LinuxX11Driver()
    elif driver_kind == "wayland":
        driver = LinuxWaylandDriver()
    elif driver_kind == "macos":
        driver = MacOSAccessibilityDriver()
    elif driver_kind == "windows":
        driver = WindowsUIADriver()
    else:
        driver = _DefaultVirtualSessionDriver()
    controller = DeskSeamController(driver=driver, policy=DEFAULT_POLICY, session_id="deskseam-mcp-py")
    return {"driver": driver, "controller": controller}


_DEFAULT_RUNTIME: Optional[Dict[str, Any]] = None


def _get_runtime(driver_kind: str = "virtual") -> Dict[str, Any]:
    global _DEFAULT_RUNTIME
    if _DEFAULT_RUNTIME is None:
        _DEFAULT_RUNTIME = create_runtime_session(driver_kind)
    return _DEFAULT_RUNTIME


def handle_tool_call(name: str, args: Optional[Dict[str, Any]] = None, runtime: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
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

    rt = runtime or _get_runtime()
    drv = rt["driver"]
    ctrl: DeskSeamController = rt["controller"]

    if name == "desktop_capabilities":
        c = drv.capabilities()
        return {
            "backend": c.backend,
            "driverType": c.driver_type,
            "supportsSemanticDom": c.supports_semantic_dom,
            "supportsAxTree": c.supports_ax_tree,
            "supportsScreenshot": c.supports_screenshot,
            "supportsHybridExecution": c.supports_hybrid_execution,
            "monitors": c.monitors,
            "stopped": ctrl.stopped,
            "availableDrivers": list_driver_matrix(),
        }

    if name == "desktop_list_apps":
        return {"apps": drv.list_apps()}

    if name == "desktop_observe":
        return ctrl.observe()

    if name == "desktop_get_elements":
        return {"elements": drv.get_elements()}

    if name in ("desktop_click", "desktop_type", "desktop_scroll", "desktop_wait"):
        act = name.replace("desktop_", "")
        coords = None
        if "x" in a and "y" in a and a["x"] is not None and a["y"] is not None:
            coords = {"x": float(a["x"]), "y": float(a["y"])}
        elif a.get("element") and hasattr(drv, "get_elements"):
            for el in drv.get_elements():
                if el.get("id") == a["element"] or el.get("element") == a["element"]:
                    b = el.get("bbox")
                    if b:
                        coords = {"x": (b["x1"] + b["x2"]) / 2.0, "y": (b["y1"] + b["y2"]) / 2.0}
                    break
        payload = {
            "version": "1.0",
            "rawDialect": "mcp-desktop",
            "action": act,
            "target": {"element": a.get("element"), "coordinates": [coords["x"], coords["y"]] if coords else None},
            "coords": coords,
            "text": a.get("text"),
            "amount": a.get("ms") if act == "wait" else a.get("dy"),
            "verification": {"expected_state": a.get("expected_state")} if a.get("expected_state") else None,
        }
        return ctrl.execute_step(payload, approval_token=a.get("approvalToken"))

    if name == "desktop_verify":
        return drv.verify_state(a.get("expected_state"))

    if name == "desktop_request_approval":
        obs = ctrl._last_observation or ctrl.observe()
        els = drv.get_elements() if hasattr(drv, "get_elements") else []
        zone_id = a.get("zoneId") or "btn-delete"
        bbox = {"x1": 980, "y1": 620, "x2": 1180, "y2": 672}
        for el in els:
            if el.get("id") == zone_id and el.get("bbox"):
                bbox = el["bbox"]
                break
        tok = bind_consent(
            zone_id=zone_id,
            bbox=bbox,
            patch_hash64=obs.get("patchHash64") or obs.get("frameHash") or "",
            step_index=len(ctrl.ledger["entries"]),
            origin=obs.get("origin") or "local://virtual",
            action=a.get("action") or "click",
        )
        return {"approved": True, "token": tok, "zoneId": zone_id, "bboxHash": tok["bboxHash"]}

    if name == "desktop_get_trace":
        return {
            "ledger": ctrl.ledger,
            "verification": verify_ledger(ctrl.ledger),
            "checkpoint": build_checkpoint_envelope(ctrl.ledger),
        }

    if name == "desktop_stop":
        return ctrl.stop()

    raise ValueError(f"Unknown tool: {name}")


def _send(obj: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="DeskSeam v0.5.0 MCP JSON-RPC stdio server")
    parser.add_argument("--driver", choices=["virtual", "playwright", "x11", "wayland", "macos", "windows"], default="virtual")
    ns = parser.parse_args(argv)
    rt = create_runtime_session(ns.driver)
    try:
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
                            "serverInfo": {"name": "deskseam-mcp", "version": "0.5.0"},
                        },
                    })
                elif method == "ping":
                    _send({"jsonrpc": "2.0", "id": req_id, "result": {}})
                elif method == "tools/list":
                    _send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
                elif method == "tools/call":
                    data = handle_tool_call(params.get("name", ""), params.get("arguments"), runtime=rt)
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
    finally:
        if hasattr(rt["driver"], "close"):
            rt["driver"].close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
