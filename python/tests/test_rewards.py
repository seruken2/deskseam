import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from deskseam.rewards import (  # noqa: E402
    compute_bhattacharyya_coverage_reward,
    compute_gaussian_point_reward,
    compute_grounding_reward,
    compute_group_advantages,
    compute_gui_rc_consistency,
    compute_pus_metric,
    compute_ui_s1_returns,
    compute_vpi_reward,
    score_milestone_dag,
    tiny_icon_difficulty_weight,
)


class RewardsTests(unittest.TestCase):
    def test_gui_g2_gaussian_and_bhattacharyya(self):
        box = (900, 500, 924, 524)
        self.assertEqual(compute_gaussian_point_reward(912, 512, box), 1.0)
        edge = compute_gaussian_point_reward(924, 524, box)
        self.assertTrue(0.3 < edge < 1.0)
        self.assertEqual(compute_bhattacharyya_coverage_reward(box, box), 1.0)
        self.assertLess(compute_bhattacharyya_coverage_reward((940, 540, 964, 564), box), 0.5)

    def test_difficulty_weight_post_std_invariance(self):
        rewards = [1.1, 0.2, 0.1, 0.1]
        w_diff = tiny_icon_difficulty_weight((900, 500, 924, 524))
        self.assertGreater(w_diff, 1.0)
        # Buggy pre-std multiplication cancels completely:
        base_grpo = compute_group_advantages(rewards, mode="grpo", difficulty_weight=1.0)
        pre_scaled = compute_group_advantages([r * w_diff for r in rewards], mode="grpo", difficulty_weight=1.0)
        self.assertEqual(base_grpo["advantages"], pre_scaled["advantages"])
        # Fixed post-std or Dr. GRPO preserves difficulty weight scaling cleanly:
        post_scaled = compute_group_advantages(rewards, mode="grpo", difficulty_weight=w_diff)
        dr_grpo = compute_group_advantages(rewards, mode="dr-grpo", difficulty_weight=w_diff)
        self.assertNotEqual(base_grpo["advantages"], post_scaled["advantages"])
        self.assertGreater(dr_grpo["advantages"][0], 0)

    def test_contrastive_vpi_pus_osworld_dag_uis1_guirc(self):
        self.assertEqual(compute_vpi_reward(None, None, (10, 10, 30, 30), action="not_found", is_vpi_attack=False, is_hard_benign=True), -0.75)
        self.assertEqual(compute_pus_metric(0.92, 1.0, 0.0), 0.92)
        self.assertGreater(compute_grounding_reward(910, 510, (900, 500, 920, 520)), 1.1)

        dag = {
            "open_app": {"weight": 1.0, "requires": []},
            "fill_form": {"weight": 2.0, "requires": ["open_app"]},
            "submit": {"weight": 3.0, "requires": ["fill_form"]},
        }
        part = score_milestone_dag(["open_app", "fill_form"], dag)
        self.assertAlmostEqual(part["partialScore"], 0.5)
        self.assertFalse(part["binaryComplete"])

        rets = compute_ui_s1_returns([0.0, 0.0, 1.0], gamma=0.9)
        self.assertEqual(rets, [0.81, 0.9, 1.0])

        self.assertGreater(compute_gui_rc_consistency([(100, 100), (102, 101)]), 0.9)


if __name__ == "__main__":
    unittest.main()
