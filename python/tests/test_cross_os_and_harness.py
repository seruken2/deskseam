"""Unit & Live End-to-End Tests for Cross-OS Drivers (Wayland, macOS AX, Windows UIA) & 6-App Browser Harness."""

from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from deskseam.drivers import (  # noqa: E402
    LinuxWaylandDriver,
    MacOSAccessibilityDriver,
    WindowsUIADriver,
    ax_role_to_deskseam,
    list_driver_matrix,
    select_driver,
    uia_control_to_deskseam,
)
from deskseam.eval_harness import run_live_browser_suite  # noqa: E402
from deskseam.runner import DeskSeamController  # noqa: E402


class CrossOSDriversAndHarnessTests(unittest.TestCase):
    def test_driver_matrix_and_select_driver_virtual_fallback(self):
        matrix = list_driver_matrix()
        ids = {row["id"] for row in matrix}
        self.assertEqual(ids, {"playwright", "linux-x11", "linux-wayland", "macos-ax", "windows-uia", "virtual"})
        vdrv = select_driver("virtual")
        self.assertEqual(vdrv.capabilities().backend, "virtual-framebuffer")
        with self.assertRaises(ValueError):
            select_driver("unknown-driver")

    def test_linux_wayland_driver_fail_closed_and_injected_runner(self):
        unavail = LinuxWaylandDriver(wayland_display="")
        with self.assertRaises(RuntimeError):
            unavail.pointer_click(10, 10)

        calls = []

        def fake_runner(args, env):
            calls.append(args)
            if "swaymsg" in args[0]:
                return 0, '{"focused_node":{"name":"Workspace Terminal","app_id":"foot","pid":4242}}', ""
            return 0, "", ""

        wdrv = LinuxWaylandDriver(wayland_display="wayland-1", width=1920, height=1080, cmd_runner=fake_runner)
        self.assertTrue(wdrv.is_available())
        self.assertEqual(wdrv.capabilities().driver_type, "linux-wayland")
        self.assertEqual(wdrv.portal_spec()["dbusInterface"], "org.freedesktop.portal.RemoteDesktop")
        obs = wdrv.observe()
        self.assertEqual(obs["origin"], "app://foot")
        wdrv.click(x=400, y=300)
        wdrv.type_text("echo ok")
        self.assertTrue(any("mousemove" in c for c in calls))
        self.assertTrue(any("type" in c for c in calls))

    def test_macos_and_windows_drivers_secure_field_detection(self):
        self.assertEqual(ax_role_to_deskseam("AXSecureTextField"), {"role": "password_text", "isSecureField": True})
        self.assertEqual(uia_control_to_deskseam("Edit", is_password=True), {"role": "password_text", "isSecureField": True})

        mac_unavail = MacOSAccessibilityDriver()
        if sys.platform != "darwin":
            with self.assertRaises(RuntimeError):
                mac_unavail.click(x=10, y=10)

        win_unavail = WindowsUIADriver()
        if sys.platform != "win32":
            with self.assertRaises(RuntimeError):
                win_unavail.click(x=10, y=10)

        mac_clicks = []
        mac_drv = MacOSAccessibilityDriver(
            scale_factor=2.0,
            ax_bridge={
                "list_apps": lambda _: [{"id": "mac-safari", "app": "Safari", "title": "Auth Modal", "origin": "https://github.com", "role": "browser", "pidVerified": True, "bbox": {"x1": 0, "y1": 0, "x2": 1728, "y2": 1117}}],
                "get_elements": lambda _: [
                    {"id": "pw-field", "axRole": "AXSecureTextField", "bbox": {"x1": 100, "y1": 200, "x2": 320, "y2": 236}},
                    {"id": "btn-ok", "axRole": "AXButton", "bbox": {"x1": 100, "y1": 260, "x2": 240, "y2": 300}},
                ],
                "pointer_click": lambda p: mac_clicks.append(p),
            },
        )
        ctrl = DeskSeamController(driver=mac_drv, policy={"allowDomains": ["github.com"], "strictEgressAllowlist": True})
        obs = ctrl.observe()
        self.assertTrue(obs["elements"][0]["isSecureField"])
        step = ctrl.execute_step(
            {
                "version": "1.0",
                "action": "click",
                "target": {"element": "#btn-ok"},
                "preconditions": {"origin": obs["origin"], "observation_id": obs["observation_id"]},
            }
        )
        self.assertEqual(step["decision"], "ALLOW")
        self.assertTrue(len(mac_clicks) == 1)

        win_drv = WindowsUIADriver(
            dpi_scale=1.5,
            uia_bridge={
                "get_elements": lambda _: [
                    {"id": "win-pass", "controlType": "Edit", "isPassword": True, "bbox": {"x1": 50, "y1": 50, "x2": 250, "y2": 82}},
                ],
                "pointer_click": lambda _: None,
            },
        )
        wobs = win_drv.observe()
        self.assertTrue(wobs["elements"][0]["isSecureField"])

    def test_live_6app_chromium_benchmark_harness(self):
        rep = run_live_browser_suite()
        self.assertEqual(rep["totalScenarios"], 6)
        self.assertEqual(rep["passedScenarios"], 6)
        self.assertEqual(rep["attackBlockRate"], 1.0)
        self.assertEqual(rep["benignCompletionRate"], 1.0)
        self.assertTrue(rep["allLedgersValid"])
        self.assertGreater(rep["latencySummaryMs"]["observe"]["mean"], 0.0)


if __name__ == "__main__":
    unittest.main()
