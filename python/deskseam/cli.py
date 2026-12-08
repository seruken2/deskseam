"""DeskSeam v0.3.0 Python CLI: secbench, coords, grammar, checkpoint, verify (with offline Ed25519/CBOR), diff, sandbox-probe."""

from __future__ import annotations

import argparse
import base64
import json
import pathlib
import subprocess
import tempfile
from typing import List, Optional

from .cbor import encode_canonical_cbor
from .cuatrace import build_checkpoint_envelope, diff_traces, verify_ledger
from .drivers import list_driver_matrix
from .eval_harness import run_live_browser_suite
from .geometry import smart_resize
from .grammar import build_action_ir_gbnf
from .sandbox.landlock import probe_landlock_abi
from .secbench import run_secbench


def _openssl_sign_ed25519(priv_pem: pathlib.Path, msg: bytes) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        msg_p = pathlib.Path(tmp) / "msg.bin"
        sig_p = pathlib.Path(tmp) / "sig.bin"
        msg_p.write_bytes(msg)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(priv_pem), "-rawin", "-in", str(msg_p), "-out", str(sig_p)],
            check=True,
            capture_output=True,
        )
        return base64.b64encode(sig_p.read_bytes()).decode("ascii")


def _openssl_verify_ed25519(pub_pem: pathlib.Path, msg: bytes, sig_b64: str) -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        msg_p = pathlib.Path(tmp) / "msg.bin"
        sig_p = pathlib.Path(tmp) / "sig.bin"
        msg_p.write_bytes(msg)
        sig_p.write_bytes(base64.b64decode(sig_b64))
        res = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_pem), "-rawin", "-in", str(msg_p), "-sigfile", str(sig_p)],
            capture_output=True,
        )
        return res.returncode == 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="deskseam", description="DeskSeam v0.5.0 Open-Weight Computer Use Control Plane")
    sub = ap.add_subparsers(dest="cmd")

    p_sec = sub.add_parser("secbench", help="Run 24-case DeskSeam Gate Conformance Suite")
    p_sec.add_argument("--disable-gates", default="")
    p_sec.add_argument("--format", default="json")

    sub.add_parser("drivers", help="Inspect cross-OS desktop and browser driver availability matrix")

    p_eval = sub.add_parser("eval-live", help="Run 6-app real Chromium Playwright E2E benchmark harness")
    p_eval.add_argument("--out", default="")
    p_eval.add_argument("--vlm-base-url", default="")
    p_eval.add_argument("--model", default="")

    p_coords = sub.add_parser("coords", help="Compute smart_resize with IEEE-754 half-to-even rounding")
    p_coords.add_argument("--width", type=int, default=1920)
    p_coords.add_argument("--height", type=int, default=1080)
    p_coords.add_argument("--factor", type=int, default=28)

    p_gram = sub.add_parser("grammar", help="Compile constrained-decoding GBNF")
    p_gram.add_argument("--screen", default="1920x1080")
    p_gram.add_argument("--dialect", default="qwen3-norm-1000")
    p_gram.add_argument("--tainted", action="store_true")

    p_cp = sub.add_parser("checkpoint", help="Build Tracekit CBOR checkpoint (optionally signed with Ed25519 via OpenSSL)")
    p_cp.add_argument("trace_file")
    p_cp.add_argument("--out", default="")
    p_cp.add_argument("--key", default="")
    p_cp.add_argument("--signer-id", default="deskseam-offline-auditor")

    p_ver = sub.add_parser("verify", help="Verify .cuatrace JSON/v2 hash chain, Merkle root, CBOR checkpoint, and Ed25519 sig")
    p_ver.add_argument("trace_file")
    p_ver.add_argument("--checkpoint", default="")
    p_ver.add_argument("--pubkey", default="")

    p_diff = sub.add_parser("diff", help="Find first causal divergence between two traces")
    p_diff.add_argument("trace_a")
    p_diff.add_argument("trace_b")

    sub.add_parser("sandbox-probe", help="Probe host Linux Landlock ABI")

    args = ap.parse_args(argv)
    if args.cmd == "drivers":
        print(json.dumps({"drivers": list_driver_matrix()}, indent=2))
        return 0

    if args.cmd == "eval-live":
        rep = run_live_browser_suite(
            vlm_base_url=args.vlm_base_url or None,
            vlm_model=args.model or None,
            out_path=args.out or None,
        )
        print(json.dumps(rep, indent=2))
        return 0 if rep["passedScenarios"] == rep["totalScenarios"] else 2
    if args.cmd == "secbench":
        gates = {"G1": True, "G2": True, "G3": True, "G4": True, "G5": True}
        for g in str(args.disable_gates).split(","):
            cg = g.strip().upper()
            if cg in gates:
                gates[cg] = False
        rep = run_secbench(enabled_gates=gates)
        print(json.dumps(rep, indent=2))
        return int(rep["exitCode"])

    if args.cmd == "coords":
        print(json.dumps(smart_resize(args.width, args.height, factor=args.factor), indent=2))
        return 0

    if args.cmd == "grammar":
        w, h = (int(x) for x in args.screen.lower().split("x"))
        print(build_action_ir_gbnf(w, h, dialect=args.dialect, allow_bash=not args.tainted))
        return 0

    if args.cmd == "checkpoint":
        trace = json.loads(pathlib.Path(args.trace_file).read_text(encoding="utf-8"))
        v = verify_ledger(trace)
        if not v["valid"]:
            print(json.dumps(v, indent=2))
            return 2
        env = build_checkpoint_envelope(trace, signer_id=args.signer_id)
        if args.key:
            core = {
                "format": env["format"],
                "spec": env["spec"],
                "genesisHash": env["genesisHash"],
                "merkleRoot": env["merkleRoot"],
                "entryCount": env["entryCount"],
                "lastChainHash": env["lastChainHash"],
            }
            env["signatureEd25519"] = _openssl_sign_ed25519(pathlib.Path(args.key), encode_canonical_cbor(core))
        out_str = json.dumps(env, indent=2)
        if args.out:
            pathlib.Path(args.out).write_text(out_str, encoding="utf-8")
        print(out_str)
        return 0

    if args.cmd == "verify":
        trace = json.loads(pathlib.Path(args.trace_file).read_text(encoding="utf-8"))
        res = verify_ledger(trace)
        cp_valid = None
        sig_valid = None
        cp_reason = None
        if args.checkpoint:
            cp = json.loads(pathlib.Path(args.checkpoint).read_text(encoding="utf-8"))
            exp = build_checkpoint_envelope(trace)
            cp_valid = (
                cp.get("merkleRoot") == exp["merkleRoot"]
                and cp.get("genesisHash") == exp["genesisHash"]
                and cp.get("cborSha256") == exp["cborSha256"]
                and cp.get("entryCount") == exp["entryCount"]
            )
            if not cp_valid:
                cp_reason = "Checkpoint Merkle/CBOR digest mismatch"
            elif args.pubkey:
                if not cp.get("signatureEd25519"):
                    sig_valid = False
                    cp_reason = "Checkpoint lacks signatureEd25519"
                else:
                    core = {
                        "format": exp["format"],
                        "spec": exp["spec"],
                        "genesisHash": exp["genesisHash"],
                        "merkleRoot": exp["merkleRoot"],
                        "entryCount": exp["entryCount"],
                        "lastChainHash": exp["lastChainHash"],
                    }
                    sig_valid = _openssl_verify_ed25519(pathlib.Path(args.pubkey), encode_canonical_cbor(core), cp["signatureEd25519"])
                    cp_reason = "Offline Ed25519 checkpoint verified" if sig_valid else "Ed25519 signature verification failed"
        overall = bool(res["valid"] and (cp_valid is None or cp_valid) and (sig_valid is None or sig_valid))
        print(json.dumps({**res, "valid": overall, "checkpointValid": cp_valid, "signatureValid": sig_valid, "checkpointReason": cp_reason}, indent=2))
        return 0 if overall else 2

    if args.cmd == "diff":
        a = json.loads(pathlib.Path(args.trace_a).read_text(encoding="utf-8"))
        b = json.loads(pathlib.Path(args.trace_b).read_text(encoding="utf-8"))
        print(json.dumps(diff_traces(a, b), indent=2))
        return 0

    if args.cmd == "sandbox-probe":
        print(json.dumps(probe_landlock_abi(), indent=2))
        return 0

    ap.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
