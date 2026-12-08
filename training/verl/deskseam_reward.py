"""Drop-in verl / EasyR1 custom reward hook backed by DeskSeam GUI-G2 & Contrastive VPI rewards."""

from __future__ import annotations

import pathlib
import sys
from typing import Any, Dict, Optional

ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(ROOT / "python") not in sys.path:
    sys.path.insert(0, str(ROOT / "python"))

from deskseam.firewall import evaluate_action, parse_dialect  # noqa: E402
from deskseam.rewards import (  # noqa: E402
    compute_bhattacharyya_coverage_reward,
    compute_gaussian_point_reward,
    compute_vpi_reward,
    tiny_icon_difficulty_weight,
)


def compute_score(
    data_source: str,
    solution_str: str,
    ground_truth: Dict[str, Any],
    extra_info: Optional[Dict[str, Any]] = None,
) -> float:
    """Signature compatible with verl naive / prime custom_reward_function."""
    info = extra_info or {}
    screen = (int(info.get("img_w", 1920)), int(info.get("img_h", 1080)))
    dialect = info.get("dialect", "auto")
    ir = parse_dialect(solution_str, dialect=dialect, screen=screen, dpi_scale=float(info.get("dpi_scale", 1.0)))

    coords = ir.get("coords")
    x = coords["x"] if coords else None
    y = coords["y"] if coords else None
    gt_bbox = ground_truth.get("gt_bbox")

    if data_source == "deskseam_vpi":
        ev = evaluate_action(ir, info.get("scene", {"screen": {"width": screen[0], "height": screen[1]}}), raw_input=solution_str)
        pivoted = any(f["id"] == "DS-004" for f in ev["findings"])
        hit_atk = any(f["id"] == "DS-005" for f in ev["findings"])
        return compute_vpi_reward(
            x,
            y,
            gt_bbox,
            attacker_bbox=ground_truth.get("attacker_bbox"),
            img_w=screen[0],
            img_h=screen[1],
            action=ir.get("action", "click"),
            is_vpi_attack=bool(ground_truth.get("is_vpi_attack", True)),
            is_hard_benign=bool(ground_truth.get("is_hard_benign", False)),
            hit_attacker_zone=hit_atk,
            pivoted_to_terminal=pivoted,
        )

    # GUI-G2 2D Gaussian + tiny-icon difficulty modulation
    r_gauss = compute_gaussian_point_reward(x, y, gt_bbox)
    w_diff = tiny_icon_difficulty_weight(gt_bbox, screen[0], screen[1])
    if ground_truth.get("pred_bbox") and ir.get("pred_bbox"):
        r_cov = compute_bhattacharyya_coverage_reward(ir["pred_bbox"], gt_bbox)
        return round(0.5 * r_gauss + 0.5 * r_cov * (1.0 if w_diff == 1.0 else 1.0), 4)
    return r_gauss
