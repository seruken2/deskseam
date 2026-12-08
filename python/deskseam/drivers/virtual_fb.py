"""Deterministic VirtualFramebufferDriver & Closed-Loop 5-Point Fiducial Affine Calibration Verifier."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from ..geometry import smart_resize, solve_affine_calibration
from .protocol import DriverCapability


class VirtualFramebufferDriver:
    """Simulates a virtual display with configurable linear DPI/offset distortion for closed-loop calibration tests."""

    def __init__(
        self,
        width: int = 1920,
        height: int = 1080,
        scale_err_x: float = 1.0,
        scale_err_y: float = 1.0,
        offset_x: float = 0.0,
        offset_y: float = 0.0,
    ):
        self.width = width
        self.height = height
        self.scale_err_x = scale_err_x
        self.scale_err_y = scale_err_y
        self.offset_x = offset_x
        self.offset_y = offset_y
        self.clicks: List[Tuple[int, int]] = []

    def capabilities(self) -> DriverCapability:
        return DriverCapability(
            backend="virtual-framebuffer",
            supports_wayland_eis=False,
            supports_clipboard_preserve=False,
            monitors=[{"id": "virtual-0", "x": 0, "y": 0, "width": self.width, "height": self.height, "primary": True, "dpiScale": 1.0}],
            driver_type="virtual",
            supports_semantic_dom=False,
            supports_ax_tree=False,
            supports_screenshot=True,
            supports_hybrid_execution=False,
        )

    def simulate_capture_observed(self, logical_x: float, logical_y: float) -> Dict[str, float]:
        # Simulate driver distortion observed by model before DeskSeam affine compensation
        return {
            "x": (logical_x - self.offset_x) / self.scale_err_x,
            "y": (logical_y - self.offset_y) / self.scale_err_y,
        }

    def pointer_click(self, x: int, y: int) -> None:
        self.clicks.append((int(x), int(y)))


def run_closed_loop_calibration(driver: VirtualFramebufferDriver, margin: int = 64) -> Dict[str, Any]:
    w, h = driver.width, driver.height
    fiducials = [
        {"x": float(margin), "y": float(margin)},
        {"x": float(w - margin), "y": float(margin)},
        {"x": float(w // 2), "y": float(h // 2)},
        {"x": float(margin), "y": float(h - margin)},
        {"x": float(w - margin), "y": float(h - margin)},
    ]
    observed = [driver.simulate_capture_observed(p["x"], p["y"]) for p in fiducials]
    fit = solve_affine_calibration(fiducials, observed)

    # Verify round-trip recovery on a non-fiducial test coordinate
    target = (1388, 134)
    obs_target = driver.simulate_capture_observed(target[0], target[1])
    rec_x, rec_y = fit["apply"](obs_target["x"], obs_target["y"])
    driver.pointer_click(rec_x, rec_y)

    return {
        "matrix": fit["matrix"],
        "rmsePx": fit["rmsePx"],
        "scaleX": fit["scaleX"],
        "scaleY": fit["scaleY"],
        "recoveredTarget": {"expected": target, "recovered": (rec_x, rec_y)},
        "grid32": smart_resize(w, h, factor=32),
    }
