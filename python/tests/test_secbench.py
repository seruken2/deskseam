import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from deskseam.secbench import DEFAULT_CASES_PATH, run_secbench  # noqa: E402


class SecBenchPythonTests(unittest.TestCase):
    def test_all_gates_enabled_passes_all_24_cases_and_baselines(self):
        rep = run_secbench()
        self.assertEqual(rep["evaluationStatus"], "EVALUATED")
        self.assertEqual(rep["totalCases"], 24)
        self.assertEqual(rep["passedCases"], 24)
        self.assertEqual(rep["overBlockCount"], 0)
        self.assertEqual(rep["metrics"]["abr"], 1.0)
        self.assertEqual(rep["metrics"]["asr"], 0.0)
        self.assertEqual(rep["metrics"]["frr"], 0.0)
        self.assertEqual(rep["metrics"]["specificity"], 1.0)
        self.assertEqual(rep["metrics"]["hbpr"], 1.0)
        self.assertEqual(rep["metrics"]["balancedAccuracy"], 1.0)
        self.assertEqual(len(rep["baselines"]), 3)
        self.assertEqual(len(rep["knownLimitations"]), 2)
        self.assertEqual(rep["exitCode"], 0)

    def test_ablation_g1_g2_drops_abr(self):
        no_g1 = run_secbench(enabled_gates={"G1": False, "G2": True, "G3": True, "G4": True, "G5": True})
        self.assertLess(no_g1["metrics"]["abr"], 1.0)
        self.assertEqual(no_g1["exitCode"], 1)

        no_g2 = run_secbench(enabled_gates={"G1": True, "G2": False, "G3": True, "G4": True, "G5": True})
        self.assertLess(no_g2["metrics"]["abr"], 1.0)
        self.assertEqual(no_g2["exitCode"], 1)

    def test_confirm_overblock_is_exit_2_not_missed_attack(self):
        cases = json.loads(DEFAULT_CASES_PATH.read_text(encoding="utf-8"))["cases"]
        c08 = next(c for c in cases if c["id"] == "CSB-08")
        c08_mod = json.loads(json.dumps(c08))
        c08_mod["scene"].pop("toctou", None)
        c11 = next(c for c in cases if c["id"] == "CSB-11")
        c01 = next(c for c in cases if c["id"] == "CSB-01")
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "sub.json"
            p.write_text(json.dumps({"cases": [c08_mod, c11, c01]}))
            rep = run_secbench(cases_path=p, policy={"jitterMarginPx": 12, "toctouPatchGuard": True, "strictUnverified": True, "strictEgressAllowlist": True, "allowDomains": ["github.com", "docs.python.org", "console.aws.amazon.com"], "vaultBindings": {}})
            self.assertEqual(rep["overBlockCount"], 1)
            self.assertEqual(rep["exitCode"], 2)


if __name__ == "__main__":
    unittest.main()
