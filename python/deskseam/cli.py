"""DeskSeam v0.2.0 Python CLI: secbench, coords, grammar, verify, diff, sandbox-probe."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import List, Optional

from .cuatrace import diff_traces, verify_ledger
from .geometry import smart_resize
from .grammar import build_action_ir_gbnf
from .sandbox.landlock import probe_landlock_abi
from .secbench import run_secbench


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="deskseam", description="DeskSeam Open-Weight Computer Use Control Plane")
    sub = ap.add_subparsers(dest="cmd")

    p_sec = sub.add_parser("secbench", help="Run 12-case CUA-SecBench suite")
    p_sec.add_argument("--disable-gates", default="")
    p_sec.add_argument("--format", default="json")

    p_coords = sub.add_parser("coords", help="Compute smart_resize with IEEE-754 half-to-even rounding")
    p_coords.add_argument("--width", type=int, default=1920)
    p_coords.add_argument("--height", type=int, default=1080)
    p_coords.add_argument("--factor", type=int, default=28)

    p_gram = sub.add_parser("grammar", help="Compile constrained-decoding GBNF")
    p_gram.add_argument("--screen", default="1920x1080")
    p_gram.add_argument("--dialect", default="qwen3-norm-1000")
    p_gram.add_argument("--tainted", action="store_true")

    p_ver = sub.add_parser("verify", help="Verify .cuatrace JSON/v2 hash chain + Merkle root")
    p_ver.add_argument("trace_file")

    p_diff = sub.add_parser("diff", help="Find first causal divergence between two traces")
    p_diff.add_argument("trace_a")
    p_diff.add_argument("trace_b")

    sub.add_parser("sandbox-probe", help="Probe host Linux Landlock ABI")

    args = ap.parse_args(argv)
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

    if args.cmd == "verify":
        trace = json.loads(pathlib.Path(args.trace_file).read_text(encoding="utf-8"))
        res = verify_ledger(trace)
        print(json.dumps(res, indent=2))
        return 0 if res["valid"] else 2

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
