"""DeskSeam v0.3.0 — Deterministic control plane for Open-Weight Computer Use AI."""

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
from .unicode_sec import (
    decode_invisible_unicode,
    find_rgi_flag_spans,
    find_rgi_zwj_spans,
    inspect_unicode_security,
)
from .ifc import (
    CONF_LEVELS,
    INTEG_LEVELS,
    ROLE_NETWORK_SINK,
    canonicalize_origin,
    create_ifc_label,
    extract_url_fragment,
    host_matches_allowlist,
    is_network_sink_role,
    join_ifc_labels,
    surface_trust_to_ifc_label,
)
from .consent import bind_consent, evaluate_approval_fatigue, hash_bbox, verify_before_actuate
from .firewall import (
    DEFAULT_POLICY,
    MIN_VAULT_SCRUB_LENGTH,
    compute_click_streak_from_ledger,
    detect_secrets_in_ir,
    evaluate_action,
    find_window_at_point,
    parse_dialect,
    to_canonical_coords,
)
from .cbor import canonical_cbor_hex, encode_canonical_cbor
from .cuatrace import (
    append_tombstone,
    build_checkpoint_envelope,
    canonical_json,
    commit_salted_field,
    compute_merkle_root,
    diff_traces,
    sha256_hex,
    verify_field_reveal,
)
from .policy_engine import SOVEREIGN_DEFAULT_POLICY_PACK, evaluate_policy_pack
from .adapters import analyze_perception_fusion, create_langgraph_interrupt_gate, parse_provider_action

__version__ = "0.3.0"

__all__ = [
    "CONF_LEVELS",
    "DEFAULT_POLICY",
    "INTEG_LEVELS",
    "MIN_VAULT_SCRUB_LENGTH",
    "ROLE_NETWORK_SINK",
    "SOVEREIGN_DEFAULT_POLICY_PACK",
    "__version__",
    "analyze_perception_fusion",
    "append_tombstone",
    "bind_consent",
    "build_checkpoint_envelope",
    "canonical_cbor_hex",
    "canonical_json",
    "canonicalize_origin",
    "commit_salted_field",
    "compute_click_streak_from_ledger",
    "compute_merkle_root",
    "compute_roi_crop",
    "create_ifc_label",
    "create_langgraph_interrupt_gate",
    "decode_invisible_unicode",
    "detect_secrets_in_ir",
    "diff_traces",
    "encode_canonical_cbor",
    "evaluate_action",
    "evaluate_approval_fatigue",
    "evaluate_policy_pack",
    "extract_url_fragment",
    "find_monitor_at_point",
    "find_rgi_flag_spans",
    "find_rgi_zwj_spans",
    "find_window_at_point",
    "hash_bbox",
    "host_matches_allowlist",
    "inspect_unicode_security",
    "internvl_dynamic_tiles",
    "is_network_sink_role",
    "is_point_in_topology",
    "join_ifc_labels",
    "map_fine_to_full",
    "normalize_topology",
    "parse_dialect",
    "parse_provider_action",
    "quantization_error_bound",
    "round_half_to_even",
    "sha256_hex",
    "smart_resize",
    "solve_affine_calibration",
    "surface_trust_to_ifc_label",
    "to_canonical_coords",
    "unpad_letterbox",
    "verify_before_actuate",
    "verify_field_reveal",
]
