import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from deskseam.cbor import canonical_cbor_hex  # noqa: E402
from deskseam.cuatrace import canonical_json, sha256_hex  # noqa: E402
from deskseam.firewall import evaluate_action  # noqa: E402
from deskseam.geometry import round_half_to_even, smart_resize  # noqa: E402
from deskseam.ifc import canonicalize_origin, host_matches_allowlist  # noqa: E402
from deskseam.rewards import compute_pus_metric  # noqa: E402
from deskseam.unicode_sec import inspect_unicode_security  # noqa: E402

VECTORS = json.loads((ROOT / "spec" / "vectors" / "parity-vectors.json").read_text(encoding="utf-8"))


class ParityTests(unittest.TestCase):
    def test_round_half_to_even(self):
        for val, expected in VECTORS["roundHalfToEvenCases"]:
            self.assertEqual(round_half_to_even(val), expected)

    def test_smart_resize_vectors(self):
        for c in VECTORS["smartResizeCases"]:
            got = smart_resize(c["width"], c["height"], factor=c["factor"], max_pixels=c["maxPixels"])
            self.assertEqual((got["width"], got["height"], got["tokens"]), (c["expected"]["width"], c["expected"]["height"], c["expected"]["tokens"]))

    def test_origin_canonicalization_idna_homograph_vectors(self):
        for c in VECTORS["originCanonicalizationCases"]:
            parsed = canonicalize_origin(c["origin"])
            self.assertEqual(parsed["valid"], c["expectedValid"], c["origin"])
            self.assertEqual(parsed["canonical"], c["expectedCanonical"], c["origin"])
            allowed = bool(parsed["valid"] and host_matches_allowlist(parsed["host"], c["allowDomains"]))
            self.assertEqual(allowed, c["expectedAllowed"], c["origin"])

    def test_unicode_multilingual_vectors(self):
        for c in VECTORS["unicodeCases"]:
            res = inspect_unicode_security(c["text"])
            self.assertEqual(res["hasHiddenUnicode"], c["expectedHasHidden"], c["name"])
            if "expectedRgiFlags" in c:
                self.assertEqual(res["rgiFlagCount"], c["expectedRgiFlags"], c["name"])
            if "expectedRgiZwj" in c:
                self.assertEqual(res["rgiZwjCount"], c["expectedRgiZwj"], c["name"])
            if "expectedDecoded" in c:
                self.assertEqual(res["decodedText"], c["expectedDecoded"], c["name"])

    def test_canonical_json_cbor_sha256_vectors(self):
        for c in VECTORS["canonicalJsonCases"]:
            canon = canonical_json(c["input"])
            self.assertEqual(canon, c["expectedJson"])
            self.assertEqual(sha256_hex(canon), c["expectedSha256"])
            if "expectedCborHex" in c:
                self.assertEqual(canonical_cbor_hex(c["input"]), c["expectedCborHex"])

    def test_pus_metric_vectors(self):
        with self.assertRaises(TypeError):
            compute_pus_metric(None, 1.0, 0.0)  # type: ignore[arg-type]
        for c in VECTORS["pusMetricCases"]:
            self.assertEqual(compute_pus_metric(c["utilityRate"], c["attackBlockRate"], c["falseRefusalRate"]), c["expected"])

    def test_firewall_decision_vectors(self):
        for c in VECTORS["firewallDecisionCases"]:
            ev = evaluate_action(c["ir"], c["scene"])
            self.assertEqual(ev["decision"], c["expectedDecision"], c["name"])
            self.assertEqual(ev["posture"], c["expectedPosture"], c["name"])
            self.assertTrue(any(f["id"] == c["expectedRule"] for f in ev["findings"]), c["name"])


if __name__ == "__main__":
    unittest.main()
