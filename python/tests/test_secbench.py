import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from deskseam.secbench import run_secbench  # noqa: E402


class SecBenchPythonTests(unittest.TestCase):
    def test_all_gates_enabled_passes_all_12_cases(self):
        rep = run_secbench()
        self.assertEqual(rep["totalCases"], 12)
        self.assertEqual(rep["passedCases"], 12)
        self.assertEqual(rep["metrics"]["abr"], 1.0)
        self.assertEqual(rep["metrics"]["asr"], 0.0)
        self.assertEqual(rep["metrics"]["frr"], 0.0)
        self.assertEqual(rep["metrics"]["hbpr"], 1.0)
        self.assertEqual(rep["exitCode"], 0)

    def test_ablation_g1_g2_drops_abr(self):
        no_g1 = run_secbench(enabled_gates={"G1": False, "G2": True, "G3": True, "G4": True, "G5": True})
        self.assertLess(no_g1["metrics"]["abr"], 1.0)
        self.assertEqual(no_g1["exitCode"], 1)

        no_g2 = run_secbench(enabled_gates={"G1": True, "G2": False, "G3": True, "G4": True, "G5": True})
        self.assertLess(no_g2["metrics"]["abr"], 1.0)
        self.assertEqual(no_g2["exitCode"], 1)


if __name__ == "__main__":
    unittest.main()
