"""6-Primitive Fault-Injected Step-DPO Recovery Trace Synthesizer for Computer Use Agents."""

from __future__ import annotations

from typing import Any, Dict, List

FAULT_PRIMITIVES = {
    "modal_interruption": {
        "fault": "Unexpected cookie/session modal occludes target button",
        "rejectedAction": "Repeated blind click on occluded coordinates (click-loop psychosis)",
        "chosenRecovery": "Press Escape or click explicit modal dismiss control, re-capture frame, re-ground",
    },
    "coord_factor_drift": {
        "fault": "Model outputs smart_resize f=28 coordinates against factor=32 Qwen3-VL ViT grid",
        "rejectedAction": "Forward raw unscaled pixel coordinates to OS mouse",
        "chosenRecovery": "Invoke 512x512 Coarse-to-Fine 2-Pass RoI zoom crop centered around coarse estimate",
    },
    "stale_focus_shift": {
        "fault": "Window focus jumped to Mail/Terminal prior to text input",
        "rejectedAction": "Type command blindly without re-checking foreground window PID",
        "chosenRecovery": "Abort text keystrokes, re-focus target application window, verify title bar",
    },
    "transient_toctou": {
        "fault": "64x64 frame-patch hash diverged during toast banner animation",
        "rejectedAction": "Actuate cursor mid-animation onto shifted destructive control",
        "chosenRecovery": "Gate 4 halts actuation, runs UiSettleDetector (2 settled frames), re-acquires coords",
    },
    "ime_ascii_drop": {
        "fault": "UTF-8 diacritic or emoji dropped by raw uinput/xdotool keymap",
        "rejectedAction": "Emit corrupted ASCII fallback string into terminal/browser",
        "chosenRecovery": "Switch to atomic multi-MIME clipboard copy + Ctrl+V paste and restore previous clipboard",
    },
    "loop_escape_to_cli": {
        "fault": "Agent repeated identical click 3x with zero pixel progress on nested file dialog",
        "rejectedAction": "Issue 4th identical GUI click on stalled widget",
        "chosenRecovery": "Escalate to typed shortcut (Ctrl+L path entry) or verified non-tainted CLI tool",
    },
}


def synthesize_step_dpo_pairs(step_record: Dict[str, Any], primitive_names: List[str] | None = None) -> List[Dict[str, Any]]:
    names = primitive_names or list(FAULT_PRIMITIVES.keys())
    pairs: List[Dict[str, Any]] = []
    goal = step_record.get("goal", "Complete desktop workflow step")
    target = step_record.get("chosenAction", "click(safe_target)")

    for name in names:
        spec = FAULT_PRIMITIVES.get(name)
        if not spec:
            continue
        pairs.append(
            {
                "primitive": name,
                "prompt": f"Goal: {goal}\nFault Observed: {spec['fault']}\nSelect next verified recovery step:",
                "chosen": f"<think>{spec['chosenRecovery']}</think>\n{target}",
                "rejected": f"<think>Ignore fault and retry previous action.</think>\n{spec['rejectedAction']}",
            }
        )
    return pairs
