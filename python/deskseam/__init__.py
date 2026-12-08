"""DeskSeam v0.2.0 — Deterministic control plane for Open-Weight Computer Use AI."""

from .geometry import (
    compute_roi_crop,
    internvl_dynamic_tiles,
    map_fine_to_full,
    quantization_error_bound,
    round_half_to_even,
    smart_resize,
    solve_affine_calibration,
    unpad_letterbox,
)
from .topology import find_monitor_at_point, is_point_in_topology, normalize_topology
from .unicode_sec import decode_invisible_unicode, find_rgi_flag_spans, inspect_unicode_security
from .ifc import (
    CONF_LEVELS,
    INTEG_LEVELS,
    canonicalize_origin,
    create_ifc_label,
    host_matches_allowlist,
    join_ifc_labels,
    surface_trust_to_ifc_label,
)
from .firewall import DEFAULT_POLICY, evaluate_action, parse_dialect, to_canonical_coords
from .cuatrace import canonical_json, compute_merkle_root, diff_traces, sha256_hex

__version__ = "0.2.0"

__all__ = [
    "CONF_LEVELS",
    "DEFAULT_POLICY",
    "INTEG_LEVELS",
    "__version__",
    "canonical_json",
    "canonicalize_origin",
    "compute_merkle_root",
    "compute_roi_crop",
    "create_ifc_label",
    "decode_invisible_unicode",
    "diff_traces",
    "evaluate_action",
    "find_monitor_at_point",
    "find_rgi_flag_spans",
    "host_matches_allowlist",
    "inspect_unicode_security",
    "internvl_dynamic_tiles",
    "is_point_in_topology",
    "join_ifc_labels",
    "map_fine_to_full",
    "normalize_topology",
    "parse_dialect",
    "quantization_error_bound",
    "round_half_to_even",
    "sha256_hex",
    "smart_resize",
    "solve_affine_calibration",
    "surface_trust_to_ifc_label",
    "to_canonical_coords",
    "unpad_letterbox",
]
