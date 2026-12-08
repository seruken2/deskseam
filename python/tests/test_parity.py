import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from deskseam.cuatrace import canonical_json, sha256_hex  # noqa: E402
from deskseam.geometry import round_half_to_even, smart_resize  # noqa: E402
from deskseam.ifc import canonicalize_origin, host_matches_allowlist  # noqa: E402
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

    def test_origin_canonicalization_vectors(self):
        for c in VECTORS["originCanonicalizationCases"]:
            parsed = canonicalize_origin(c["origin"])
            self.assertEqual(parsed["valid"], c["expectedValid"])
            self.assertEqual(parsed["canonical"], c["expectedCanonical"])
            allowed = bool(parsed["valid"] and host_matches_allowlist(parsed["host"], c["allowDomains"]))
            self.assertEqual(allowed, c["expectedAllowed"])

    def test_unicode_vectors(self):
        for c in VECTORS["unicodeCases"]:
            res = inspect_unicode_security(c["text"])
            self.assertEqual(res["hasHiddenUnicode"], c["expectedHasHidden"])
            if "expectedRgiFlags" in c:
                self.assertEqual(res["rgiFlagCount"], c["expectedRgiFlags"])
            if "expectedDecoded" in c:
                self.assertEqual(res["decodedText"], c["expectedDecoded"])

    def test_canonical_json_sha256_vectors(self):
        for c in VECTORS["canonicalJsonCases"]:
            canon = canonical_json(c["input"])
            self.assertEqual(canon, c["expectedJson"])
            self.assertEqual(sha256_hex(canon), c["expectedSha256"])


if __name__ == "__main__":
    unittest.main()
