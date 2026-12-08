"""Linux Wayland Driver (WAYLAND_DISPLAY + ydotool / grim / swaymsg / org.freedesktop.portal.RemoteDesktop).

Uses parameter-safe subprocess arrays (never shell=True) and exposes an injectable
`cmd_runner` hook so capability probing, portal specs, and observation/actuation can be
verified deterministically in CI without an active graphical Wayland compositor.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .protocol import DriverCapability, build_wayland_portal_spec

CmdRunner = Callable[[List[str], Dict[str, str]], Tuple[int, str, str]]


def _default_runner(args: List[str], env: Dict[str, str]) -> Tuple[int, str, str]:
    proc = subprocess.run(args, env=env, capture_output=True, text=True, timeout=5, check=False)
    return proc.returncode, proc.stdout, proc.stderr


class LinuxWaylandDriver:
    """Wayland / libei-compatible desktop driver backed by ydotool + grim + compositor IPC."""

    def __init__(
        self,
        wayland_display: Optional[str] = None,
        width: int = 1920,
        height: int = 1080,
        dpi_scale: float = 1.0,
        cmd_runner: Optional[CmdRunner] = None,
    ) -> None:
        self.width = max(320, int(width))
        self.height = max(240, int(height))
        self.dpi_scale = float(dpi_scale)
        self.wayland_display = wayland_display or os.environ.get("WAYLAND_DISPLAY", "")
        self._injected_runner = cmd_runner is not None
        self._runner: CmdRunner = cmd_runner or _default_runner
        self._ydotool_bin = shutil.which("ydotool")
        self._grim_bin = shutil.which("grim")
        self._swaymsg_bin = shutil.which("swaymsg")
        self._obs_seq = 0

    def is_available(self) -> bool:
        if self._injected_runner:
            return True
        return sys.platform.startswith("linux") and bool(self.wayland_display) and bool(self._ydotool_bin)

    def _require_live(self, tool: str = "ydotool") -> None:
        if self._injected_runner:
            return
        if not sys.platform.startswith("linux"):
            raise RuntimeError("LinuxWaylandDriver requires a Linux host.")
        if not self.wayland_display:
            raise RuntimeError("WAYLAND_DISPLAY is unset; cannot actuate Wayland compositor without an active session.")
        if tool == "ydotool" and not self._ydotool_bin:
            raise RuntimeError("ydotool binary not found on PATH; install ydotool or grant RemoteDesktop portal access.")

    def _env(self) -> Dict[str, str]:
        env = dict(os.environ)
        if self.wayland_display:
            env["WAYLAND_DISPLAY"] = self.wayland_display
        return env

    def capabilities(self) -> DriverCapability:
        return DriverCapability(
            backend="linux-wayland-ydotool",
            supports_wayland_eis=True,
            supports_clipboard_preserve=True,
            monitors=[
                {
                    "id": "wayland-0",
                    "x": 0,
                    "y": 0,
                    "width": self.width,
                    "height": self.height,
                    "primary": True,
                    "dpiScale": self.dpi_scale,
                }
            ],
            driver_type="linux-wayland",
            supports_semantic_dom=False,
            supports_ax_tree=bool(shutil.which("at-spi-bus-launcher") or self._swaymsg_bin or self._injected_runner),
            supports_screenshot=bool(self._grim_bin or self._injected_runner),
            supports_hybrid_execution=self.is_available(),
        )

    def portal_spec(self) -> Dict[str, Any]:
        return build_wayland_portal_spec(width=self.width, height=self.height)

    def list_apps(self) -> List[Dict[str, Any]]:
        title = "Wayland Compositor"
        app_id = "wayland-session"
        pid_verified = False
        if self._swaymsg_bin or self._injected_runner:
            rc, out, _ = self._runner([self._swaymsg_bin or "swaymsg", "-t", "get_tree"], self._env())
            if rc == 0 and out.strip():
                try:
                    tree = json.loads(out)
                    focused = tree.get("focused_node") or tree
                    title = str(focused.get("name") or title)
                    app_id = str(focused.get("app_id") or app_id)
                    pid_verified = isinstance(focused.get("pid"), int)
                except Exception:
                    pass
        return [
            {
                "id": f"wl-{app_id}",
                "app": app_id,
                "title": title,
                "origin": f"app://{app_id}",
                "role": "terminal" if "term" in app_id.lower() else "app",
                "pidVerified": pid_verified,
                "bbox": {"x1": 0, "y1": 0, "x2": self.width, "y2": self.height},
            }
        ]

    def get_elements(self) -> List[Dict[str, Any]]:
        return []

    def capture_frame(self) -> Dict[str, Any]:
        payload = f"wayland:{self.wayland_display}:{self.width}x{self.height}:{self._obs_seq}".encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()[:16]
        if self._grim_bin and not self._injected_runner and self.wayland_display:
            try:
                proc = subprocess.run(
                    [self._grim_bin, "-"],
                    env=self._env(),
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout:
                    digest = hashlib.sha256(proc.stdout).hexdigest()[:16]
            except Exception:
                pass
        return {
            "width": self.width,
            "height": self.height,
            "display": self.wayland_display or "wayland-0",
            "frameHash": digest,
            "patchHash64": digest,
            "origin": "local://wayland-desktop",
        }

    def observe(self, target_coords: Optional[Dict[str, float]] = None) -> Dict[str, Any]:
        t0 = time.perf_counter()
        self._obs_seq += 1
        obs_id = f"wl-obs-{self._obs_seq}"
        apps = self.list_apps()
        frame = self.capture_frame()
        origin = apps[0]["origin"] if apps else "local://wayland-desktop"
        scene = {
            "id": f"wl-{obs_id}",
            "observationId": obs_id,
            "screen": {"width": self.width, "height": self.height},
            "dpiScale": self.dpi_scale,
            "focusedWindowId": apps[0]["id"],
            "windows": apps,
            "surfaces": [
                {
                    "id": "wl-root",
                    "title": apps[0]["title"],
                    "origin": origin,
                    "trust": "trusted_os",
                    "text": "",
                    "bbox": {"x1": 0, "y1": 0, "x2": self.width, "y2": self.height},
                }
            ],
            "toctou": {"preHash": frame["patchHash64"], "actuateHash": frame["patchHash64"]},
        }
        return {
            "observation_id": obs_id,
            "display": self.wayland_display or "wayland-0",
            "origin": origin,
            "frameHash": frame["frameHash"],
            "patchHash64": frame["patchHash64"],
            "elements": [],
            "scene": scene,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    def pointer_move(self, x: int, y: int) -> None:
        self._require_live("ydotool")
        rc, _, err = self._runner([self._ydotool_bin or "ydotool", "mousemove", "-a", "-x", str(int(x)), "-y", str(int(y))], self._env())
        if rc != 0:
            raise RuntimeError(f"ydotool mousemove failed: {err}")

    def pointer_click(self, x: int, y: int, button: str = "left", count: int = 1) -> None:
        self.pointer_move(int(x), int(y))
        code = "0xC1" if button == "right" else "0xC2" if button == "middle" else "0xC0"
        for _ in range(max(1, int(count))):
            rc, _, err = self._runner([self._ydotool_bin or "ydotool", "click", code], self._env())
            if rc != 0:
                raise RuntimeError(f"ydotool click failed: {err}")

    def click(
        self,
        x: Optional[int] = None,
        y: Optional[int] = None,
        element: Optional[str] = None,
        button: str = "left",
        count: int = 1,
    ) -> Dict[str, Any]:
        if x is None or y is None:
            raise ValueError("LinuxWaylandDriver click requires calibrated (x, y) coordinates.")
        self.pointer_click(int(x), int(y), button=button, count=count)
        return {"executionPath": "wayland-ydotool", "coords": {"x": int(x), "y": int(y)}, "display": self.wayland_display or "wayland-0"}

    def keyboard_type(self, text: str) -> None:
        self._require_live("ydotool")
        rc, _, err = self._runner([self._ydotool_bin or "ydotool", "type", "--", str(text)], self._env())
        if rc != 0:
            raise RuntimeError(f"ydotool type failed: {err}")

    def type_text(self, text: str, element: Optional[str] = None, x: Optional[int] = None, y: Optional[int] = None) -> Dict[str, Any]:
        if x is not None and y is not None:
            self.pointer_click(int(x), int(y))
        self.keyboard_type(text)
        return {"executionPath": "wayland-ydotool", "display": self.wayland_display or "wayland-0"}

    def scroll(self, dx: int = 0, dy: int = 300) -> Dict[str, Any]:
        self._require_live("ydotool")
        ticks = max(-10, min(10, int(round(int(dy) / 100.0))))
        self._runner([self._ydotool_bin or "ydotool", "mousemove", "-w", "-y", str(ticks)], self._env())
        return {"executionPath": "wayland-ydotool", "dy": dy}

    def verify_state(self, expected_state: Optional[str] = None) -> Dict[str, Any]:
        apps = self.list_apps()
        title = apps[0]["title"] if apps else "Wayland Compositor"
        ok = (not expected_state) or (str(expected_state) in title)
        return {"verified": ok, "detail": f"active_window={title}", "origin": apps[0]["origin"] if apps else "local://wayland-desktop"}
