"""Signed multi-monitor virtual desktop topology helpers."""

from __future__ import annotations

from typing import Any, Dict, List, Optional


def normalize_topology(
    monitors: Optional[List[Dict[str, Any]]] = None,
    fallback_screen: Optional[Dict[str, int]] = None,
    fallback_dpi: float = 1.0,
) -> List[Dict[str, Any]]:
    fb = fallback_screen or {"width": 1920, "height": 1080}
    if monitors:
        out = []
        for idx, m in enumerate(monitors):
            out.append(
                {
                    "id": m.get("id", f"display-{idx}"),
                    "x": int(m.get("x", 0)),
                    "y": int(m.get("y", 0)),
                    "width": max(1, int(m.get("width", 1920))),
                    "height": max(1, int(m.get("height", 1080))),
                    "dpiScale": max(0.5, float(m.get("dpiScale", fallback_dpi))),
                    "primary": bool(m.get("primary", idx == 0)),
                }
            )
        return out
    return [
        {
            "id": "primary",
            "x": 0,
            "y": 0,
            "width": max(1, int(fb.get("width", 1920))),
            "height": max(1, int(fb.get("height", 1080))),
            "dpiScale": max(0.5, float(fallback_dpi)),
            "primary": True,
        }
    ]


def find_monitor_at_point(
    x: float,
    y: float,
    monitors: Optional[List[Dict[str, Any]]] = None,
) -> Optional[Dict[str, Any]]:
    for m in normalize_topology(monitors):
        if m["x"] <= x <= m["x"] + m["width"] and m["y"] <= y <= m["y"] + m["height"]:
            return m
    return None


def is_point_in_topology(
    x: float,
    y: float,
    monitors: Optional[List[Dict[str, Any]]] = None,
    fallback_screen: Optional[Dict[str, int]] = None,
) -> bool:
    topo = normalize_topology(monitors, fallback_screen)
    return find_monitor_at_point(x, y, topo) is not None
