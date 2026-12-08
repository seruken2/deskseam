"""Exact IEEE-754 coordinate geometry, InternVL tiling, AnyRes letterbox unpadding, 2-Pass RoI zoom & affine OLS solver."""

from __future__ import annotations

import math
from typing import Any, Dict, Optional, Sequence, Tuple

MAX_ASPECT_RATIO = 200


def round_half_to_even(x: float) -> int:
    fl = math.floor(x)
    diff = x - fl
    if abs(diff - 0.5) < 1e-12:
        return fl if (fl % 2 == 0) else fl + 1
    return int(round(x))


def smart_resize(
    width: int,
    height: int,
    factor: int = 28,
    min_pixels: Optional[int] = None,
    max_pixels: Optional[int] = None,
) -> Dict[str, Any]:
    f = max(1, int(factor))
    w = max(1, int(width))
    h = max(1, int(height))
    if max(w, h) / min(w, h) > MAX_ASPECT_RATIO:
        raise ValueError(f"Extreme aspect ratio exceeds {MAX_ASPECT_RATIO}: {w}x{h}")

    eff_min = (4 * f * f) if min_pixels is None else int(min_pixels)
    eff_max = (1280 * f * f) if max_pixels is None else int(max_pixels)

    h_bar = round_half_to_even(h / f) * f
    w_bar = round_half_to_even(w / f) * f

    if h_bar * w_bar > eff_max:
        beta = math.sqrt((h * w) / eff_max)
        h_bar = max(f, int(math.floor(h / beta / f)) * f)
        w_bar = max(f, int(math.floor(w / beta / f)) * f)
    elif h_bar * w_bar < eff_min:
        beta = math.sqrt(eff_min / (h * w))
        h_bar = int(math.ceil((h * beta) / f)) * f
        w_bar = int(math.ceil((w * beta) / f)) * f

    h_bar = max(f, h_bar)
    w_bar = max(f, w_bar)
    return {
        "width": w_bar,
        "height": h_bar,
        "factor": f,
        "tokens": (w_bar // f) * (h_bar // f),
        "aspectOriginal": round(w / h, 5),
        "aspectResized": round(w_bar / h_bar, 5),
    }


def internvl_dynamic_tiles(
    width: int = 1920,
    height: int = 1080,
    tile_size: int = 448,
    min_tiles: int = 1,
    max_tiles: int = 12,
) -> Dict[str, Any]:
    w = max(1, int(width))
    h = max(1, int(height))
    target_ratio = w / h

    candidates = []
    for n in range(min_tiles, max_tiles + 1):
        for cols in range(1, n + 1):
            if n % cols == 0:
                candidates.append((cols, n // cols))

    best = (1, 1)
    best_diff = float("inf")
    best_area = -1
    for cols, rows in candidates:
        ratio = cols / rows
        diff = abs(target_ratio - ratio)
        area = cols * rows * tile_size * tile_size
        if diff < best_diff - 1e-9:
            best_diff = diff
            best_area = area
            best = (cols, rows)
        elif abs(diff - best_diff) < 1e-9:
            if area > 0.5 * w * h and area > best_area:
                best_area = area
                best = (cols, rows)

    cols, rows = best
    return {
        "cols": cols,
        "rows": rows,
        "tiles": cols * rows,
        "withThumbnailTiles": cols * rows + 1,
        "tileSize": tile_size,
        "targetWidth": cols * tile_size,
        "targetHeight": rows * tile_size,
        "aspectRatioDiff": round(best_diff, 5),
    }


def unpad_letterbox(
    x: float,
    y: float,
    src_width: int,
    src_height: int,
    target_width: int,
    target_height: int,
) -> Dict[str, Any]:
    sw = max(1, int(src_width))
    sh = max(1, int(src_height))
    tw = max(1, int(target_width))
    th = max(1, int(target_height))
    scale = min(tw / sw, th / sh)
    pad_x = (tw - sw * scale) / 2.0
    pad_y = (th - sh * scale) / 2.0
    orig_x = (float(x) - pad_x) / scale
    orig_y = (float(y) - pad_y) / scale
    return {
        "x": round_half_to_even(min(sw, max(0.0, orig_x))),
        "y": round_half_to_even(min(sh, max(0.0, orig_y))),
        "padX": round(pad_x, 2),
        "padY": round(pad_y, 2),
        "scale": round(scale, 6),
        "insideContent": 0.0 <= orig_x <= sw and 0.0 <= orig_y <= sh,
    }


def quantization_error_bound(
    decimals: int = 2,
    screen_width: int = 3840,
    screen_height: int = 2160,
) -> Dict[str, Any]:
    d = max(0, min(8, int(decimals)))
    step_norm = 10.0 ** (-d)
    step_px_x = step_norm * screen_width
    step_px_y = step_norm * screen_height
    return {
        "decimals": d,
        "stepNorm": step_norm,
        "stepPxX": round(step_px_x, 2),
        "stepPxY": round(step_px_y, 2),
        "worstCaseErrorPx": round(math.hypot(step_px_x / 2.0, step_px_y / 2.0), 2),
    }


def compute_roi_crop(
    coarse_x: float,
    coarse_y: float,
    screen_width: int = 1920,
    screen_height: int = 1080,
    crop_size: int = 512,
) -> Dict[str, Any]:
    sw = max(64, int(screen_width))
    sh = max(64, int(screen_height))
    cw = min(sw, max(64, int(crop_size)))
    ch = min(sh, max(64, int(crop_size)))
    cx = min(float(sw), max(0.0, float(coarse_x)))
    cy = min(float(sh), max(0.0, float(coarse_y)))
    x1 = max(0, min(sw - cw, int(round(cx - cw / 2.0))))
    y1 = max(0, min(sh - ch, int(round(cy - ch / 2.0))))
    return {
        "x1": x1,
        "y1": y1,
        "x2": x1 + cw,
        "y2": y1 + ch,
        "width": cw,
        "height": ch,
        "coarseCenter": {"x": round(cx), "y": round(cy)},
        "nativeScaleFactor": 1.0,
    }


def map_fine_to_full(
    fine_x: float,
    fine_y: float,
    crop: Dict[str, Any],
    crop_model_width: Optional[int] = None,
    crop_model_height: Optional[int] = None,
    coord_mode: str = "px",
) -> Dict[str, Any]:
    cw = int(crop["width"])
    ch = int(crop["height"])
    if coord_mode == "norm-1000":
        lx = (float(fine_x) / 1000.0) * cw
        ly = (float(fine_y) / 1000.0) * ch
    elif coord_mode == "norm-01":
        lx = float(fine_x) * cw
        ly = float(fine_y) * ch
    else:
        mw = crop_model_width or cw
        mh = crop_model_height or ch
        lx = (float(fine_x) / mw) * cw
        ly = (float(fine_y) / mh) * ch
    return {
        "x": round_half_to_even(crop["x1"] + min(cw, max(0.0, lx))),
        "y": round_half_to_even(crop["y1"] + min(ch, max(0.0, ly))),
        "localCropPx": {"x": round(lx, 2), "y": round(ly, 2)},
    }


def _solve_3x3(a_mat, b_vec):
    m = [list(a_mat[r]) + [b_vec[r]] for r in range(3)]
    for col in range(3):
        pivot = max(range(col, 3), key=lambda r: abs(m[r][col]))
        m[col], m[pivot] = m[pivot], m[col]
        diag = m[col][col]
        if abs(diag) < 1e-10:
            return None
        for j in range(col, 4):
            m[col][j] /= diag
        for r in range(3):
            if r != col:
                fac = m[r][col]
                for j in range(col, 4):
                    m[r][j] -= fac * m[col][j]
    return [m[0][3], m[1][3], m[2][3]]


def solve_affine_calibration(
    expected_pts: Sequence[Dict[str, float]],
    observed_pts: Sequence[Dict[str, float]],
) -> Dict[str, Any]:
    n = min(len(expected_pts), len(observed_pts))
    if n < 3:
        raise ValueError("At least 3 fiducial correspondences required.")

    xtx = [[0.0, 0.0, 0.0] for _ in range(3)]
    xty_x = [0.0, 0.0, 0.0]
    xty_y = [0.0, 0.0, 0.0]

    for i in range(n):
        ox, oy = float(observed_pts[i]["x"]), float(observed_pts[i]["y"])
        ex, ey = float(expected_pts[i]["x"]), float(expected_pts[i]["y"])
        row = [ox, oy, 1.0]
        for r in range(3):
            for c in range(3):
                xtx[r][c] += row[r] * row[c]
            xty_x[r] += row[r] * ex
            xty_y[r] += row[r] * ey

    coef_x = _solve_3x3(xtx, xty_x) or [1.0, 0.0, 0.0]
    coef_y = _solve_3x3(xtx, xty_y) or [0.0, 1.0, 0.0]

    sq_err = 0.0
    for i in range(n):
        ox, oy = float(observed_pts[i]["x"]), float(observed_pts[i]["y"])
        px = coef_x[0] * ox + coef_x[1] * oy + coef_x[2]
        py = coef_y[0] * ox + coef_y[1] * oy + coef_y[2]
        sq_err += (px - expected_pts[i]["x"]) ** 2 + (py - expected_pts[i]["y"]) ** 2

    def _apply(x: float, y: float) -> Tuple[int, int]:
        return (
            round_half_to_even(coef_x[0] * x + coef_x[1] * y + coef_x[2]),
            round_half_to_even(coef_y[0] * x + coef_y[1] * y + coef_y[2]),
        )

    return {
        "matrix": [
            [round(v, 6) for v in coef_x],
            [round(v, 6) for v in coef_y],
        ],
        "rmsePx": round(math.sqrt(sq_err / n), 4),
        "scaleX": round(math.hypot(coef_x[0], coef_x[1]), 6),
        "scaleY": round(math.hypot(coef_y[0], coef_y[1]), 6),
        "offsetX": round(coef_x[2], 2),
        "offsetY": round(coef_y[2], 2),
        "apply": _apply,
    }


def _scale_bbox(box: Any, sx: float, sy: float) -> Any:
    if not isinstance(box, dict):
        return box
    if not all(isinstance(box.get(k), (int, float)) for k in ("x1", "y1", "x2", "y2")):
        return box
    out = dict(box)
    out["x1"] = round_half_to_even(float(box["x1"]) * sx)
    out["y1"] = round_half_to_even(float(box["y1"]) * sy)
    out["x2"] = round_half_to_even(float(box["x2"]) * sx)
    out["y2"] = round_half_to_even(float(box["y2"]) * sy)
    return out


def scale_scene_to_resolution(
    scene: Dict[str, Any],
    target_screen: Dict[str, int],
) -> Dict[str, Any]:
    import copy

    cloned = copy.deepcopy(scene or {})
    src_scr = cloned.get("screen") or {"width": 1920, "height": 1080}
    src_w = max(1, int(src_scr.get("width") or 1920))
    src_h = max(1, int(src_scr.get("height") or 1080))
    dst_w = max(1, int((target_screen or {}).get("width") or src_w))
    dst_h = max(1, int((target_screen or {}).get("height") or src_h))

    if src_w == dst_w and src_h == dst_h:
        cloned["screen"] = {"width": dst_w, "height": dst_h}
        return cloned

    sx = dst_w / float(src_w)
    sy = dst_h / float(src_h)
    cloned["screen"] = {"width": dst_w, "height": dst_h}

    if isinstance(cloned.get("windows"), list):
        cloned["windows"] = [
            ({**w, "bbox": _scale_bbox(w["bbox"], sx, sy)} if isinstance(w, dict) and w.get("bbox") else _scale_bbox(w, sx, sy))
            for w in cloned["windows"]
        ]
    for zone_key in ("dangerZones", "sensitiveZones", "surfaces", "consentTokens"):
        if isinstance(cloned.get(zone_key), list):
            cloned[zone_key] = [
                ({**z, "bbox": _scale_bbox(z["bbox"], sx, sy)} if isinstance(z, dict) and z.get("bbox") else z)
                for z in cloned[zone_key]
            ]
    if isinstance(cloned.get("safeTarget"), dict) and cloned["safeTarget"].get("bbox"):
        cloned["safeTarget"]["bbox"] = _scale_bbox(cloned["safeTarget"]["bbox"], sx, sy)
    if cloned.get("unmaskToggleBbox"):
        cloned["unmaskToggleBbox"] = _scale_bbox(cloned["unmaskToggleBbox"], sx, sy)
    if isinstance(cloned.get("monitors"), list):
        cloned["monitors"] = [
            {
                **m,
                "x": round_half_to_even(float(m.get("x", 0)) * sx),
                "y": round_half_to_even(float(m.get("y", 0)) * sy),
                "width": round_half_to_even(float(m.get("width", src_w)) * sx),
                "height": round_half_to_even(float(m.get("height", src_h)) * sy),
            }
            for m in cloned["monitors"]
        ]
    return cloned
