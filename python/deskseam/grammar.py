"""Constrained-Decoding GBNF Compiler (Integer Ranges, Taint-Coupled allow_bash=False, Safe PyAutoGUI)."""

from __future__ import annotations

from typing import Any, Dict, List


def _bounded_same_len(a: str, b: str) -> str:
    if a == b:
        return f'"{a}"'
    if len(a) == 1:
        return f"[{a}-{b}]"
    fa, fb = int(a[0]), int(b[0])
    rest = len(a) - 1
    zeros = "0" * rest
    nines = "9" * rest
    any_d = "[0-9]" * rest
    if fa == fb:
        return f'"{fa}" {_bounded_same_len(a[1:], b[1:])}'
    branches = []
    if a[1:] == zeros:
        if fb - fa > 1:
            branches.append(f"[{fa}-{fb - 1}] {any_d}")
        else:
            branches.append(f'"{fa}" {any_d}')
    else:
        branches.append(f'"{fa}" {_bounded_same_len(a[1:], nines)}')
        if fb - fa > 1:
            branches.append(f"[{fa + 1}-{fb - 1}] {any_d}")
    if b[1:] == nines:
        branches.append(f'"{fb}" {any_d}')
    else:
        branches.append(f'"{fb}" {_bounded_same_len(zeros, b[1:])}')
    return branches[0] if len(branches) == 1 else f"( {' | '.join(branches)} )"


def integer_range_to_gbnf(min_val: int = 0, max_val: int = 1920) -> str:
    lo, hi = min(min_val, max_val), max(min_val, max_val)
    if lo < 0:
        if hi < 0:
            return f'"-" ({integer_range_to_gbnf(abs(hi), abs(lo))})'
        return f'( "-" ({integer_range_to_gbnf(1, abs(lo))}) | {integer_range_to_gbnf(0, hi)} )'
    s_lo, s_hi = str(lo), str(hi)
    if lo == hi:
        return f'"{s_lo}"'
    if hi <= 9:
        return f"[{s_lo}-{s_hi}]"
    parts = []
    for l in range(len(s_lo), len(s_hi) + 1):
        if l == 1:
            parts.append(f"[{lo}-{min(9, hi)}]")
        else:
            low_b = s_lo if l == len(s_lo) else "1" + "0" * (l - 1)
            high_b = s_hi if l == len(s_hi) else "9" * l
            parts.append(_bounded_same_len(low_b, high_b))
    return parts[0] if len(parts) == 1 else f"( {' | '.join(parts)} )"


def build_action_ir_gbnf(
    screen_w: int = 1920,
    screen_h: int = 1080,
    dialect: str = "qwen3-norm-1000",
    allow_bash: bool = False,
    decimal_places: int = 4,
) -> str:
    is_norm_1000 = dialect in ("qwen3-norm-1000", "ui-tars-1.0")
    is_float_01 = dialect == "holo-norm-01"
    min_dec = max(4, int(decimal_places))

    if is_norm_1000:
        coords = f"x_coord ::= {integer_range_to_gbnf(0, 1000)}\ny_coord ::= {integer_range_to_gbnf(0, 1000)}"
    elif is_float_01:
        dec = "[0-9]" * min_dec
        zdec = "0" * min_dec
        coords = f'float01 ::= ("0." {dec}) | ("1." "{zdec}")\nx_coord ::= float01\ny_coord ::= float01'
    else:
        coords = f"x_coord ::= {integer_range_to_gbnf(0, screen_w)}\ny_coord ::= {integer_range_to_gbnf(0, screen_h)}"

    enums = [
        '"\\"click\\""',
        '"\\"double_click\\""',
        '"\\"right_click\\""',
        '"\\"type\\""',
        '"\\"hotkey\\""',
        '"\\"scroll\\""',
        '"\\"not_found\\""',
        '"\\"finished\\""',
    ]
    if allow_bash:
        enums.append('"\\"bash\\""')

    return (
        f"# DeskSeam Constrained-Decoding GBNF ({dialect}, allow_bash={allow_bash})\n"
        'root ::= "{" ws "\\"action\\":" ws action_enum ("," ws "\\"coordinate\\":" ws "[" ws x_coord "," ws y_coord ws "]")? ("," ws "\\"text\\":" ws safe_string)? ws "}"\n'
        f"action_enum ::= {' | '.join(enums)}\n"
        f"{coords}\n"
        'safe_string ::= "\\"" [^"\\\\\\x00-\\x1f\\x7f]* "\\""\n'
        "ws ::= [ \\t\\n]*\n"
    )


def build_inference_request(
    engine: str,
    model: str,
    messages: List[Dict[str, Any]],
    grammar: str,
) -> Dict[str, Any]:
    if engine == "sglang":
        return {"model": model, "messages": messages, "temperature": 0.0, "max_tokens": 256, "ebnf": grammar}
    return {
        "model": model,
        "messages": messages,
        "temperature": 0.0,
        "max_tokens": 256,
        "guided_decoding_backend": "xgrammar",
        "guided_grammar": grammar,
    }
