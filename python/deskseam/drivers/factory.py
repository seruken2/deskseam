"""Unified Cross-OS Driver Discovery Matrix & Factory."""

from __future__ import annotations

import importlib.util
import os
import shutil
import sys
from typing import Any, Dict, List

from .browser_playwright import PlaywrightBrowserDriver
from .linux_wayland import LinuxWaylandDriver
from .linux_x11 import LinuxX11Driver
from .macos_ax import MacOSAccessibilityDriver
from .virtual_fb import VirtualFramebufferDriver
from .windows_uia import WindowsUIADriver


def list_driver_matrix() -> List[Dict[str, Any]]:
    has_playwright = importlib.util.find_spec("playwright") is not None
    has_browser_bin = bool(shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser"))
    has_x11 = sys.platform.startswith("linux") and bool(shutil.which("xdotool")) and bool(os.environ.get("DISPLAY") or shutil.which("Xvfb"))
    has_wl = sys.platform.startswith("linux") and bool(os.environ.get("WAYLAND_DISPLAY")) and bool(shutil.which("ydotool"))
    has_mac = sys.platform == "darwin"
    has_win = sys.platform == "win32"

    return [
        {
            "id": "playwright",
            "backend": "playwright-chromium",
            "platform": "cross-platform (browser)",
            "available": bool(has_playwright and has_browser_bin),
            "supportsSemanticDom": True,
            "supportsAxTree": True,
            "supportsHybridExecution": True,
            "reason": "Playwright + Chromium available" if (has_playwright and has_browser_bin) else "Install playwright or Chromium",
        },
        {
            "id": "linux-x11",
            "backend": "linux-x11-xdotool",
            "platform": "linux (X11 / Xvfb)",
            "available": has_x11,
            "supportsSemanticDom": False,
            "supportsAxTree": bool(shutil.which("at-spi-bus-launcher") or has_x11),
            "supportsHybridExecution": has_x11,
            "reason": "xdotool + DISPLAY/Xvfb detected" if has_x11 else "Requires Linux X11 + xdotool + DISPLAY/Xvfb",
        },
        {
            "id": "linux-wayland",
            "backend": "linux-wayland-ydotool",
            "platform": "linux (Wayland + libei/ydotool)",
            "available": has_wl,
            "supportsSemanticDom": False,
            "supportsAxTree": bool(shutil.which("swaymsg") or has_wl),
            "supportsHybridExecution": has_wl,
            "reason": "WAYLAND_DISPLAY + ydotool detected" if has_wl else "WAYLAND_DISPLAY / ydotool inactive (injectable for CI)",
        },
        {
            "id": "macos-ax",
            "backend": "macos-ax-quartz",
            "platform": "darwin (AXUIElement + Quartz CGEvent)",
            "available": has_mac,
            "supportsSemanticDom": False,
            "supportsAxTree": has_mac,
            "supportsHybridExecution": has_mac,
            "reason": "macOS Darwin runtime" if has_mac else f"Host OS is {sys.platform} (injectable ax_bridge supported)",
        },
        {
            "id": "windows-uia",
            "backend": "windows-uia-sendinput",
            "platform": "win32 (UIAutomation + SendInput)",
            "available": has_win,
            "supportsSemanticDom": False,
            "supportsAxTree": has_win,
            "supportsHybridExecution": has_win,
            "reason": "Windows win32 runtime" if has_win else f"Host OS is {sys.platform} (injectable uia_bridge supported)",
        },
        {
            "id": "virtual",
            "backend": "virtual-framebuffer",
            "platform": "deterministic software fb",
            "available": True,
            "supportsSemanticDom": False,
            "supportsAxTree": False,
            "supportsHybridExecution": False,
            "reason": "Always available for deterministic calibration & CI simulation",
        },
    ]


def select_driver(preferred: str = "auto", **kwargs: Any) -> Any:
    choice = str(preferred or "auto").strip().lower()
    if choice == "auto":
        for row in list_driver_matrix():
            if row["available"] and row["id"] != "virtual":
                choice = row["id"]
                break
        if choice == "auto":
            choice = "virtual"

    if choice in ("playwright", "browser"):
        return PlaywrightBrowserDriver(**kwargs)
    if choice in ("linux-x11", "x11"):
        return LinuxX11Driver(**kwargs)
    if choice in ("linux-wayland", "wayland"):
        return LinuxWaylandDriver(**kwargs)
    if choice in ("macos-ax", "macos", "darwin"):
        return MacOSAccessibilityDriver(**kwargs)
    if choice in ("windows-uia", "windows", "win32"):
        return WindowsUIADriver(**kwargs)
    if choice == "virtual":
        return VirtualFramebufferDriver(**kwargs)
    raise ValueError(f"Unsupported DeskSeam driver backend: {preferred}")
