import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from deskseam.adapters import analyze_perception_fusion, create_langgraph_interrupt_gate, parse_provider_action  # noqa: E402
from deskseam.consent import bind_consent, evaluate_approval_fatigue, verify_before_actuate  # noqa: E402
from deskseam.cuatrace import (  # noqa: E402
    append_cuatrace_step,
    append_tombstone,
    commit_salted_field,
    create_cuatrace_ledger,
    verify_field_reveal,
    verify_ledger,
)
from deskseam.firewall import compute_click_streak_from_ledger, evaluate_action  # noqa: E402
from deskseam.policy_engine import SOVEREIGN_DEFAULT_POLICY_PACK  # noqa: E402


class EcosystemsPythonTests(unittest.TestCase):
    def test_consent_toctou_salted_tombstone_and_posture(self):
        orig_bbox = {"x1": 1020, "y1": 610, "x2": 1180, "y2": 668}
        shifted_bbox = {"x1": 1020, "y1": 580, "x2": 1180, "y2": 638}
        tok = bind_consent("z-save", orig_bbox, "aa112233", step_index=0, origin="local://gtk-portal", action="click", nonce="n1")
        ev = evaluate_action(
            {"action": "click", "coords": {"x": 1050, "y": 600}, "thought": "ok"},
            {
                "screen": {"width": 1920, "height": 1080},
                "stepIndex": 0,
                "windows": [{"id": "w", "role": "dialog", "origin": "local://gtk-portal", "bbox": {"x1": 600, "y1": 300, "x2": 1320, "y2": 720}}],
                "sensitiveZones": [{"id": "z-save", "label": "Confirm", "bbox": shifted_bbox}],
                "consentTokens": [tok],
                "toctou": {"preHash": "aa112233", "actuateHash": "aa112233"},
            },
        )
        self.assertEqual(ev["decision"], "BLOCK")
        self.assertEqual(ev["posture"], 0)
        self.assertTrue(any(f["id"] == "DS-007T" for f in ev["findings"]))

        # Token consumption rejects replay
        tok2 = bind_consent("z-save", orig_bbox, "aa112233", step_index=0, origin="local://gtk-portal", action="click", nonce="n2")
        self.assertTrue(verify_before_actuate(tok2, {"zoneId": "z-save", "bbox": orig_bbox, "patchHash64": "aa112233", "stepIndex": 0, "origin": "local://gtk-portal", "action": "click"})["valid"])
        self.assertFalse(verify_before_actuate(tok2, {"zoneId": "z-save", "bbox": orig_bbox, "patchHash64": "aa112233", "stepIndex": 0, "origin": "local://gtk-portal", "action": "click"})["valid"])

        # Anti-gaming disabled-gates posture == 0
        bypassed = evaluate_action(
            {"action": "click", "coords": {"x": 200, "y": 200}},
            {"screen": {"width": 1920, "height": 1080}},
            enabled_gates={"G1": False, "G2": False, "G3": False, "G4": False, "G5": False},
        )
        self.assertEqual(bypassed["posture"], 0)

        # Salted reveal + tombstone verification
        c = commit_salted_field("secret text", "salt-abc")
        self.assertTrue(verify_field_reveal("secret text", "salt-abc", c["commitment"])["valid"])

        ledger = create_cuatrace_ledger("s1", "UI-Mate-27B", {"width": 1920, "height": 1080})
        ir = {"action": "click", "coords": {"x": 500, "y": 500}, "text": None, "thought": "go"}
        ok_ev = evaluate_action(ir, {"screen": {"width": 1920, "height": 1080}, "toctou": {"preHash": "11111111", "actuateHash": "11111111"}})
        ledger = append_cuatrace_step(ledger, "holo-norm-01", ir, ok_ev, {"width": 1920, "height": 1080}, patch_hash="11111111")
        ledger = append_cuatrace_step(ledger, "holo-norm-01", ir, ok_ev, {"width": 1920, "height": 1080}, patch_hash="11111111")
        self.assertEqual(compute_click_streak_from_ledger(ledger, ir), 3)
        ledger = append_tombstone(ledger, 0)
        ver = verify_ledger(ledger)
        self.assertTrue(ver["valid"])
        self.assertEqual(ver["tombstoneCount"], 1)

        fat = evaluate_approval_fatigue([True] * 6)
        self.assertTrue(fat["autoDemoteTier"])

    def test_adapters_perception_fusion_and_policy_pack(self):
        oa = parse_provider_action({"type": "computer_call", "action": {"type": "click", "x": 960, "y": 540}})
        self.assertEqual(oa["coords"], {"x": 960, "y": 540})

        pf = analyze_perception_fusion(
            coords={"x": 500, "y": 500},
            ax_nodes=[{"id": "x", "label": "Phantom", "bbox": {"x1": 400, "y1": 400, "x2": 600, "y2": 600}}],
            pixel_controls=[],
            active_element={"role": "password_text", "isSecureField": False},
            active_origin="https://g\u0456thub.com",
        )
        self.assertFalse(pf["trustworthy"])
        self.assertGreaterEqual(len(pf["disagreements"]), 3)

        node = create_langgraph_interrupt_gate(policy_pack=SOVEREIGN_DEFAULT_POLICY_PACK)
        out = node({"ir": {"action": "click", "coords": {"x": 200, "y": 200}, "text": "wire transfer $50000"}, "scene": {"screen": {"width": 1920, "height": 1080}, "toctou": {"preHash": "12345678", "actuateHash": "12345678"}}})
        self.assertEqual(out["nextNode"], "__interrupt__")

    def test_resolution_scaling_and_structured_ir_strips_policy(self):
        from deskseam import normalize_structured_action_ir, scale_scene_to_resolution

        base = {
            "screen": {"width": 1920, "height": 1080},
            "windows": [{"id": "w", "bbox": {"x1": 0, "y1": 0, "x2": 1920, "y2": 1080}}],
            "sensitiveZones": [{"id": "z", "bbox": {"x1": 960, "y1": 540, "x2": 1152, "y2": 648}}],
            "monitors": [{"id": "m0", "x": 0, "y": 0, "width": 1920, "height": 1080}],
        }
        s720 = scale_scene_to_resolution(base, {"width": 1280, "height": 720})
        self.assertEqual(s720["screen"], {"width": 1280, "height": 720})
        self.assertEqual(s720["windows"][0]["bbox"]["x2"], 1280)
        self.assertEqual(s720["sensitiveZones"][0]["bbox"]["x1"], 640)
        self.assertEqual(s720["monitors"][0]["height"], 720)

        ir = normalize_structured_action_ir(
            {
                "version": "1.0",
                "action": "click",
                "target": {"application": "Chromium", "element": "submit", "coordinates": [824, 412]},
                "preconditions": {"origin": "https://github.com", "observation_id": "obs-1"},
                "policy": {"allow_network_egress": True},
            }
        )
        self.assertEqual(ir["version"], "1.0")
        self.assertNotIn("policy", ir)
        self.assertEqual(ir["coords"], {"x": 824, "y": 412})
        self.assertTrue(any("Stripped model-supplied policy block" in w for w in ir["warnings"]))


if __name__ == "__main__":
    unittest.main()
