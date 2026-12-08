"""Cross-OS NDJSON-RPC DriverBackend Protocol & Wayland RemoteDesktop/PipeWire/libei Spec."""

from __future__ import annotations

import dataclasses
from typing import Any, Dict, List, Protocol


@dataclasses.dataclass
class DriverCapability:
    backend: str
    supports_wayland_eis: bool
    supports_clipboard_preserve: bool
    monitors: List[Dict[str, Any]]
    driver_type: str = "virtual"
    supports_semantic_dom: bool = False
    supports_ax_tree: bool = False
    supports_screenshot: bool = True
    supports_hybrid_execution: bool = False


class DriverBackend(Protocol):
    def capabilities(self) -> DriverCapability: ...
    def pointer_move(self, x: int, y: int) -> None: ...
    def pointer_click(self, x: int, y: int, button: str = "left", count: int = 1) -> None: ...
    def keyboard_type(self, text: str) -> None: ...
    def capture_frame(self) -> Dict[str, Any]: ...


def build_wayland_portal_spec(width: int = 1920, height: int = 1080) -> Dict[str, Any]:
    return {
        "dbusInterface": "org.freedesktop.portal.RemoteDesktop",
        "deviceTypes": ["KEYBOARD", "POINTER"],
        "eisTransport": "ConnectToEIS -> libei stream fd",
        "videoStream": "org.freedesktop.portal.ScreenCast -> PipeWire",
        "fallback": "ydotool + /dev/uinput absolute EV_ABS tablet",
        "clipboardPolicy": {
            "saveMultiMime": ["text/plain;charset=utf-8", "text/html"],
            "excludeHints": ["x-kde-passwordManagerHint", "org.gnome.keyring.password"],
            "restoreAfterMs": 120,
        },
        "logicalBounds": {"width": width, "height": height},
    }
