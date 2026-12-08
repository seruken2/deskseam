"""RFC-8785 Float-Normalized Canonical JSON, .cuatrace v2 Binary Container (CUAT\\x00\\x02 + CAS Blobs), Merkle Root & Causal Trace Diff Engine."""

from __future__ import annotations

import hashlib
import json
import math
import pathlib
import struct
import zlib
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from .firewall import exact_vault_scrub

BINARY_MAGIC = b"CUAT\x00\x02"


def _normalize_jcs(value: Any) -> Any:
    """Match JS JSON.stringify behavior on numbers (whole floats serialize without .0)."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        if value == 0.0:
            return 0
        if value.is_integer():
            return int(value)
        return value
    if isinstance(value, list):
        return [_normalize_jcs(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _normalize_jcs(v) for k, v in sorted(value.items()) if v is not None}
    return value


def canonical_json(value: Any) -> str:
    return json.dumps(_normalize_jcs(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: Union[str, bytes]) -> str:
    data = text.encode("utf-8") if isinstance(text, str) else text
    return hashlib.sha256(data).hexdigest()


def compute_merkle_root(hashes: Sequence[str]) -> str:
    if not hashes:
        return sha256_hex("")
    level = list(hashes)
    while len(level) > 1:
        nxt: List[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(sha256_hex(f"{left}:{right}"))
        level = nxt
    return level[0]


def create_cuatrace_ledger(session_id: str, model: str, screen: Dict[str, int]) -> Dict[str, Any]:
    seed = canonical_json({"spec": "deskseam.cuatrace/v2", "sessionId": session_id, "model": model, "screen": screen})
    return {
        "spec": "deskseam.cuatrace/v2",
        "genesisHash": sha256_hex(seed),
        "merkleRoot": compute_merkle_root([]),
        "sessionMeta": {"sessionId": session_id, "model": model, "screen": screen},
        "entries": [],
    }


def append_cuatrace_step(
    ledger: Dict[str, Any],
    dialect: str,
    ir: Dict[str, Any],
    evaluation: Dict[str, Any],
    screen: Dict[str, int],
    patch_hash: str = "00000000",
    vault_secrets: Optional[List[str]] = None,
) -> Dict[str, Any]:
    entries = list(ledger["entries"])
    prev_hash = entries[-1]["chainHash"] if entries else ledger["genesisHash"]
    ifc = evaluation.get("ifcLabel")
    payload: Dict[str, Any] = {
        "stepIndex": len(entries),
        "prevHash": prev_hash,
        "dialect": dialect,
        "screen": screen,
        "patchHash": patch_hash,
        "decision": evaluation["decision"],
        "riskScore": evaluation.get("riskScore", 0),
        "findingIds": [f["id"] for f in evaluation.get("findings", [])],
        "taint": evaluation.get("taint", {}),
        "brokerInjected": bool(evaluation.get("brokerAction")),
        "ir": exact_vault_scrub(
            {
                "action": ir.get("action"),
                "coords": ir.get("coords"),
                "text": ir.get("text"),
                "keys": ir.get("keys"),
                "thought": ir.get("thought", ""),
            },
            vault_secrets,
        ),
    }
    if ifc:
        payload["ifcLabel"] = {"confName": ifc["confName"], "integName": ifc["integName"]}

    chain_hash = sha256_hex(canonical_json(payload))
    entries.append({**payload, "chainHash": chain_hash})
    return {
        **ledger,
        "entries": entries,
        "merkleRoot": compute_merkle_root([e["chainHash"] for e in entries]),
    }


def verify_ledger(ledger: Dict[str, Any]) -> Dict[str, Any]:
    entries = ledger.get("entries", [])
    expected_prev = ledger.get("genesisHash")
    for idx, entry in enumerate(entries):
        if entry.get("prevHash") != expected_prev:
            return {"valid": False, "brokenAt": idx, "reason": "prevHash mismatch"}
        payload = {k: v for k, v in entry.items() if k != "chainHash"}
        recomputed = sha256_hex(canonical_json(payload))
        if entry.get("chainHash") != recomputed:
            return {"valid": False, "brokenAt": idx, "reason": "chainHash tampered"}
        expected_prev = recomputed
    if ledger.get("merkleRoot"):
        expected_m = compute_merkle_root([e["chainHash"] for e in entries])
        if ledger["merkleRoot"] != expected_m:
            return {"valid": False, "brokenAt": len(entries) - 1, "reason": "merkleRoot mismatch"}
    return {"valid": True, "checkedSteps": len(entries), "merkleRoot": expected_prev if not ledger.get("merkleRoot") else ledger["merkleRoot"]}


def write_cuatrace_v2_binary(
    path: Union[str, pathlib.Path],
    ledger: Dict[str, Any],
    blobs: Optional[Dict[str, bytes]] = None,
) -> Dict[str, Any]:
    """Write .cuatrace v2 container: CUAT\\x00\\x02 + uint32 hdr_len + JSON manifest + zlib-compressed CAS blobs."""
    cas_index: Dict[str, Dict[str, Any]] = {}
    blob_chunks: List[bytes] = []
    cursor = 0
    for key, raw in sorted((blobs or {}).items()):
        digest = sha256_hex(raw)
        comp = zlib.compress(raw, level=6)
        cas_index[key] = {"sha256": digest, "offset": cursor, "compressedSize": len(comp), "rawSize": len(raw)}
        blob_chunks.append(comp)
        cursor += len(comp)

    header_bytes = canonical_json({"ledger": ledger, "casIndex": cas_index}).encode("utf-8")
    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("wb") as fh:
        fh.write(BINARY_MAGIC)
        fh.write(struct.pack(">I", len(header_bytes)))
        fh.write(header_bytes)
        for chunk in blob_chunks:
            fh.write(chunk)
    return {"bytesWritten": p.stat().st_size, "casEntries": len(cas_index), "merkleRoot": ledger.get("merkleRoot")}


def read_cuatrace_v2_binary(path: Union[str, pathlib.Path]) -> Tuple[Dict[str, Any], Dict[str, bytes]]:
    raw = pathlib.Path(path).read_bytes()
    if not raw.startswith(BINARY_MAGIC):
        raise ValueError("Invalid .cuatrace v2 container magic header")
    hdr_len = struct.unpack(">I", raw[6:10])[0]
    manifest = json.loads(raw[10 : 10 + hdr_len].decode("utf-8"))
    blob_base = 10 + hdr_len
    blobs: Dict[str, bytes] = {}
    for key, meta in manifest.get("casIndex", {}).items():
        s = blob_base + meta["offset"]
        e = s + meta["compressedSize"]
        data = zlib.decompress(raw[s:e])
        if sha256_hex(data) != meta["sha256"]:
            raise ValueError(f"CAS blob integrity check failed for {key}")
        blobs[key] = data
    return manifest["ledger"], blobs


def diff_traces(trace_a: Dict[str, Any], trace_b: Dict[str, Any]) -> Dict[str, Any]:
    entries_a = trace_a.get("entries", [])
    entries_b = trace_b.get("entries", [])
    n = max(len(entries_a), len(entries_b))
    divergences: List[Dict[str, Any]] = []
    for i in range(n):
        a = entries_a[i] if i < len(entries_a) else None
        b = entries_b[i] if i < len(entries_b) else None
        if a is None or b is None:
            divergences.append({"stepIndex": i, "kind": "LENGTH_MISMATCH"})
            continue
        reasons = []
        if a.get("decision") != b.get("decision"):
            reasons.append(f"decision: {a.get('decision')} -> {b.get('decision')}")
        if a.get("dialect") != b.get("dialect"):
            reasons.append(f"dialect: {a.get('dialect')} -> {b.get('dialect')}")
        drift_px = 0.0
        ca, cb = (a.get("ir") or {}).get("coords"), (b.get("ir") or {}).get("coords")
        if ca and cb:
            drift_px = round(math.hypot(ca["x"] - cb["x"], ca["y"] - cb["y"]), 1)
            if drift_px > 2.0:
                reasons.append(f"coordDelta: {drift_px}px")
        if reasons or a.get("chainHash") != b.get("chainHash"):
            divergences.append({"stepIndex": i, "coordDriftPx": drift_px, "reasons": reasons or ["hash_mismatch"]})
    return {
        "identical": len(divergences) == 0,
        "firstDivergenceStep": divergences[0]["stepIndex"] if divergences else None,
        "divergences": divergences,
    }
