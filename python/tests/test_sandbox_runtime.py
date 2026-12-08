import asyncio
import pathlib
import socket
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from deskseam.context import UiSettleDetector, compute_dhash64_luma  # noqa: E402
from deskseam.drivers.virtual_fb import VirtualFramebufferDriver, run_closed_loop_calibration  # noqa: E402
from deskseam.sandbox.egress_proxy import DnsPinningEgressProxy, validate_ip_is_public  # noqa: E402
from deskseam.sandbox.landlock import probe_landlock_abi  # noqa: E402
from deskseam.sandbox.seccomp import build_seccomp_bpf  # noqa: E402


class SandboxRuntimeTests(unittest.TestCase):
    def test_virtual_fb_closed_loop_affine_calibration(self):
        drv = VirtualFramebufferDriver(width=1920, height=1080, scale_err_x=1.06, scale_err_y=0.97, offset_x=14.0, offset_y=-9.0)
        res = run_closed_loop_calibration(drv)
        self.assertLess(res["rmsePx"], 0.05)
        self.assertEqual(res["recoveredTarget"]["expected"], res["recoveredTarget"]["recovered"])

    def test_ui_settle_blink_suppressor(self):
        det = UiSettleDetector()
        h_a = compute_dhash64_luma([[r * 10 + c for c in range(9)] for r in range(8)])
        h_b = compute_dhash64_luma([[r * 10 + (8 - c) for c in range(9)] for r in range(8)])
        self.assertFalse(det.observe(h_a)["settled"])
        self.assertFalse(det.observe(h_b)["settled"])
        self.assertFalse(det.observe(h_a)["settled"])
        res4 = det.observe(h_b)
        self.assertTrue(res4["settled"])
        self.assertTrue(res4["blinkingSuppressed"])

    def test_seccomp_and_landlock_isolated_subprocess(self):
        probe = probe_landlock_abi()
        self.assertIsInstance(probe, dict)
        bpf = build_seccomp_bpf()
        self.assertGreater(bpf["instructionCount"], 8)

        # Always test Landlock/seccomp in a child subprocess so test runner stays unrestricted
        code = f"""
import sys, pathlib
sys.path.insert(0, {str(ROOT / 'python')!r})
from deskseam.sandbox.seccomp import install_seccomp_filter
from deskseam.sandbox.landlock import LandlockSandbox
with open({str(ROOT / 'README.md') if (ROOT / 'README.md').exists() else __file__!r}, 'rb'):
    pass
r_ll = LandlockSandbox(read_only=['/usr', '/lib', '/etc'], read_write=['/tmp']).apply()
r_sc = install_seccomp_filter()
print('OK', r_ll.get('applied'), r_sc.get('applied'))
"""
        proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("OK", proc.stdout)

    def test_dns_pinning_proxy_blocks_imds_loopback_and_allows_pinned(self):
        self.assertFalse(validate_ip_is_public("169.254.169.254"))
        self.assertFalse(validate_ip_is_public("127.0.0.1"))
        self.assertFalse(validate_ip_is_public("100.64.1.2"))
        self.assertFalse(validate_ip_is_public("fd00:ec2::254"))
        self.assertTrue(validate_ip_is_public("140.82.114.4"))

        async def _run():
            # Mock resolver mapping allowed domain to IMDS IP -> must reject DNS rebinding!
            def _evil_resolver(host, port, type=0):
                if host == "rebind.github.com":
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

            proxy = DnsPinningEgressProxy(
                allow_domains=["github.com"],
                vault_secrets={"gh_tok": {"allowedHost": "github.com", "secret": "ghp_superSecretToken12345"}},
                resolver=_evil_resolver,
            )
            port = await proxy.start()
            try:
                # Connect over localhost and issue CONNECT to rebinder -> expects 403 Forbidden
                r, w = await asyncio.open_connection("127.0.0.1", port)
                w.write(b"CONNECT rebind.github.com:443 HTTP/1.1\r\nHost: rebind.github.com:443\r\n\r\n")
                await w.drain()
                resp = await r.read(1024)
                w.close()
                self.assertIn(b"403 Forbidden", resp)

                # Non-allowlisted domain -> 403 Forbidden
                r2, w2 = await asyncio.open_connection("127.0.0.1", port)
                w2.write(b"CONNECT evil.tld:443 HTTP/1.1\r\nHost: evil.tld:443\r\n\r\n")
                await w2.drain()
                resp2 = await r2.read(1024)
                w2.close()
                self.assertIn(b"403 Forbidden", resp2)

                # Channel A vault injection check
                swapped = proxy.inject_channel_a_headers("api.github.com", b"Authorization: Bearer {{vault:gh_tok}}\r\n")
                self.assertIn(b"ghp_superSecretToken12345", swapped)
                with self.assertRaises(PermissionError):
                    proxy.inject_channel_a_headers("evil.tld", b"Authorization: Bearer {{vault:gh_tok}}\r\n")
            finally:
                await proxy.stop()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
