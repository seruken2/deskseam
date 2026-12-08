"""RadixAttention Prefix-Cache Scheduler, Frame-Diff Gate, and Blink-Suppressed UI Settle Detector."""

from __future__ import annotations

import dataclasses
from typing import Any, Dict, List, Optional, Sequence


def hamming_distance_64(hex_a: str, hex_b: str) -> int:
    a = int(str(hex_a).replace("0x", "")[-16:] or "0", 16)
    b = int(str(hex_b).replace("0x", "")[-16:] or "0", 16)
    return (a ^ b).bit_count()


def compute_dhash64_luma(pixels_9x8: Sequence[Sequence[float]]) -> str:
    """Compute 64-bit difference hash across a 9x8 luma grid (pure Python, 0 deps)."""
    bits = 0
    for row in range(8):
        r = pixels_9x8[row]
        for col in range(8):
            bits = (bits << 1) | (1 if r[col] > r[col + 1] else 0)
    return f"{bits:016x}"


@dataclasses.dataclass
class UiSettleDetector:
    """Detects visual settling while suppressing 2-period blinking text carets (A -> B -> A)."""

    max_wait_frames: int = 8
    stable_threshold_bits: int = 2
    _history: List[str] = dataclasses.field(default_factory=list)

    def reset(self) -> None:
        self._history.clear()

    def observe(self, dhash64_hex: str) -> Dict[str, Any]:
        self._history.append(dhash64_hex)
        if len(self._history) < 2:
            return {"settled": False, "reason": "need_at_least_2_frames", "blinkingSuppressed": False}

        h_curr = self._history[-1]
        h_prev = self._history[-2]
        d1 = hamming_distance_64(h_curr, h_prev)
        if d1 <= self.stable_threshold_bits:
            return {"settled": True, "reason": "consecutive_frame_match", "blinkingSuppressed": False, "hamming": d1}

        # 2-period blink suppression: F(t) == F(t-2) and F(t-1) == F(t-3) -> cursor caret oscillation!
        if len(self._history) >= 4:
            h_m2 = self._history[-3]
            h_m3 = self._history[-4]
            if hamming_distance_64(h_curr, h_m2) <= 1 and hamming_distance_64(h_prev, h_m3) <= 1:
                return {"settled": True, "reason": "blink_cursor_2period_suppressed", "blinkingSuppressed": True, "hamming": d1}

        return {"settled": False, "reason": "ui_animating", "blinkingSuppressed": False, "hamming": d1}


@dataclasses.dataclass
class BlockAlignedContextWindow:
    """Evicts historical frames only at epoch block boundaries to preserve RadixAttention prefix KV caches."""

    epoch_stride: int = 4
    max_keep_images: int = 2
    steps: List[Dict[str, Any]] = dataclasses.field(default_factory=list)

    def push(self, thought: str, image_b64: Optional[str] = None) -> List[Dict[str, Any]]:
        self.steps.append({"thought": thought, "image_b64": image_b64})
        if len(self.steps) > self.max_keep_images and (len(self.steps) % self.epoch_stride == 0):
            cutoff = len(self.steps) - self.max_keep_images
            for i in range(cutoff):
                self.steps[i]["image_b64"] = None
        return self.steps
