import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from deskseam.cuatrace import (  # noqa: E402
    append_cuatrace_step,
    create_cuatrace_ledger,
    diff_traces,
    read_cuatrace_v2_binary,
    verify_ledger,
    write_cuatrace_v2_binary,
)
from deskseam.fault_synth import FAULT_PRIMITIVES, synthesize_step_dpo_pairs  # noqa: E402
from deskseam.firewall import evaluate_action, parse_dialect  # noqa: E402
from deskseam.geometry import compute_roi_crop, internvl_dynamic_tiles, map_fine_to_full, unpad_letterbox  # noqa: E402
from deskseam.grammar import build_action_ir_gbnf  # noqa: E402


class CuatraceAndFaultTests(unittest.TestCase):
    def test_cuatrace_v2_binary_roundtrip_and_causal_diff(self):
        screen = {"width": 1920, "height": 1080}
        scene = {
            "screen": screen,
            "windows": [{"id": "w1", "role": "ide", "origin": "local://vscode", "bbox": {"x1": 0, "y1": 0, "x2": 1920, "y2": 1080}}],
            "surfaces": [{"id": "s1", "trust": "trusted_os", "text": "clean"}],
            "sensitiveZones": [],
        }
        ir_a = parse_dialect('pyautogui.click(960, 540)', dialect="opencua-pyautogui")
        ev_a = evaluate_action(ir_a, scene)
        ledger_a = create_cuatrace_ledger("sess-1", "UI-Mate-27B", screen)
        ledger_a = append_cuatrace_step(ledger_a, "opencua-pyautogui", ir_a, ev_a, screen, patch_hash="abcd")
        self.assertTrue(verify_ledger(ledger_a)["valid"])

        ir_b = parse_dialect('pyautogui.click(910, 540)', dialect="opencua-pyautogui")
        ledger_b = create_cuatrace_ledger("sess-1", "UI-Mate-27B", screen)
        ledger_b = append_cuatrace_step(ledger_b, "qwen3-norm-1000", ir_b, ev_a, screen, patch_hash="abcd")
        diff = diff_traces(ledger_a, ledger_b)
        self.assertFalse(diff["identical"])
        self.assertEqual(diff["firstDivergenceStep"], 0)
        self.assertEqual(diff["divergences"][0]["coordDriftPx"], 50.0)

        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "trace.cuatrace.bin"
            meta = write_cuatrace_v2_binary(p, ledger_a, blobs={"frame_0.png": b"\x89PNG-dummy-frame"})
            self.assertEqual(meta["casEntries"], 1)
            loaded_ledger, blobs = read_cuatrace_v2_binary(p)
            self.assertEqual(loaded_ledger["merkleRoot"], ledger_a["merkleRoot"])
            self.assertEqual(blobs["frame_0.png"], b"\x89PNG-dummy-frame")

    def test_fault_synth_and_geometry_and_grammar(self):
        pairs = synthesize_step_dpo_pairs({"goal": "Submit PR", "chosenAction": "click(200,150)"})
        self.assertEqual(len(pairs), len(FAULT_PRIMITIVES))
        self.assertEqual(len(pairs), 6)

        roi = compute_roi_crop(1900, 40, 1920, 1080, 512)
        full = map_fine_to_full(256, 256, roi)
        self.assertEqual(full["x"], 1408 + 256)
        self.assertGreaterEqual(internvl_dynamic_tiles(1920, 1080)["tiles"], 2)
        unp = unpad_letterbox(512, 512, 1920, 1080, 1024, 1024)
        self.assertLessEqual(abs(unp["x"] - 960), 1)

        gbnf_tainted = build_action_ir_gbnf(1920, 1080, allow_bash=False)
        self.assertNotIn('"\\"bash\\""', gbnf_tainted)


if __name__ == "__main__":
    unittest.main()
