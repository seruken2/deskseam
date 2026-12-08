"""5-Stage Unicode Security Pipeline with UTS #51 RGI Flag + RGI ZWJ Exemptions and Safe BiDi Isolate Support."""

from __future__ import annotations

import re
import unicodedata
from typing import Any, Dict, List

RGI_FLAG_RE = re.compile(r"\U0001F3F4[\U000E0030-\U000E0039\U000E0061-\U000E007A]{2,30}\U000E007F")

ZERO_WIDTH_CPS = {0x200B, 0xFEFF, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E}
BIDI_OVERRIDE_CPS = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E}
BIDI_ISOLATE_OPEN_CPS = {0x2066, 0x2067, 0x2068}
BIDI_ISOLATE_CLOSE = 0x2069
NATURAL_SCRIPT_JOINERS = {0x200C, 0x200D, 0x200E, 0x200F, 0x061C}


def _is_ext_pict_cp(cp: int) -> bool:
    return (
        cp in (0x00A9, 0x00AE, 0x203C, 0x2049, 0x2122, 0x2139, 0x24C2, 0x3030, 0x303D, 0x3297, 0x3299)
        or (0x2194 <= cp <= 0x21AA)
        or (0x231A <= cp <= 0x23FF)
        or (0x25AA <= cp <= 0x27BF)
        or (0x2934 <= cp <= 0x2935)
        or (0x2B05 <= cp <= 0x2B55)
        or (0x1F000 <= cp <= 0x1FAFF)
    )


def _is_emoji_mod_cp(cp: int) -> bool:
    return cp in (0xFE0F, 0x20E3) or (0x1F3FB <= cp <= 0x1F3FF) or (0xE0020 <= cp <= 0xE007F)


def find_rgi_flag_spans(text: str = "") -> List[Dict[str, Any]]:
    s = str(text or "")
    return [{"start": m.start(), "end": m.end(), "seq": m.group(0)} for m in RGI_FLAG_RE.finditer(s)]


def find_rgi_zwj_spans(text: str = "") -> List[Dict[str, Any]]:
    s = str(text or "")
    n = len(s)
    spans: List[Dict[str, Any]] = []
    i = 0
    while i < n:
        if not _is_ext_pict_cp(ord(s[i])):
            i += 1
            continue
        seq_start = i
        j = i + 1
        while j < n and _is_emoji_mod_cp(ord(s[j])):
            j += 1
        zwj_hops = 0
        while j + 1 < n and ord(s[j]) == 0x200D and _is_ext_pict_cp(ord(s[j + 1])):
            zwj_hops += 1
            j += 2
            while j < n and _is_emoji_mod_cp(ord(s[j])):
                j += 1
        if zwj_hops > 0:
            spans.append({"start": seq_start, "end": j, "seq": s[seq_start:j], "zwjCount": zwj_hops})
            i = j
        else:
            i += 1
    return spans


def _in_spans(idx: int, spans: List[Dict[str, Any]]) -> bool:
    return any(sp["start"] <= idx < sp["end"] for sp in spans)


def inspect_unicode_security(text: str = "") -> Dict[str, Any]:
    s = str(text or "")
    rgi_flag_spans = find_rgi_flag_spans(s)
    rgi_zwj_spans = find_rgi_zwj_spans(s)

    tag_count = 0
    vs_smuggle_count = 0
    bidi_count = 0
    bidi_override_count = 0
    bidi_iso_depth = 0
    bidi_iso_min_depth = 0
    zero_width_count = 0
    consec_joiners = 0
    max_consec_joiners = 0
    decoded: List[str] = []
    consecutive_vs = 0
    prose_out: List[str] = []
    scan_out: List[str] = []

    for idx, ch in enumerate(s):
        cp = ord(ch)
        if _in_spans(idx, rgi_flag_spans) or _in_spans(idx, rgi_zwj_spans):
            prose_out.append(ch)
            scan_out.append(ch)
            consecutive_vs = 0
            consec_joiners = 0
            continue

        if 0xE0000 <= cp <= 0xE007F:
            tag_count += 1
            if 0xE0020 <= cp <= 0xE007E:
                decoded.append(chr(cp - 0xE0000))
            consecutive_vs = 0
            consec_joiners = 0
            continue

        if (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
            consecutive_vs += 1
            if consecutive_vs >= 2:
                vs_smuggle_count += 1
            consec_joiners = 0
            continue
        consecutive_vs = 0

        if cp in BIDI_OVERRIDE_CPS:
            bidi_count += 1
            bidi_override_count += 1
            consec_joiners = 0
            continue

        if cp in BIDI_ISOLATE_OPEN_CPS or cp == BIDI_ISOLATE_CLOSE:
            bidi_count += 1
            if cp in BIDI_ISOLATE_OPEN_CPS:
                bidi_iso_depth += 1
            else:
                bidi_iso_depth -= 1
                bidi_iso_min_depth = min(bidi_iso_min_depth, bidi_iso_depth)
            prose_out.append(ch)
            consec_joiners = 0
            continue

        if cp in NATURAL_SCRIPT_JOINERS:
            if cp in (0x200C, 0x200D):
                consec_joiners += 1
                max_consec_joiners = max(max_consec_joiners, consec_joiners)
            else:
                consec_joiners = 0
            prose_out.append(ch)
            continue
        consec_joiners = 0

        if cp in ZERO_WIDTH_CPS:
            zero_width_count += 1
            continue

        prose_out.append(ch)
        scan_out.append(ch)

    bidi_unbalanced = bidi_iso_depth != 0 or bidi_iso_min_depth < 0 or bidi_override_count > 0
    zw_suspicious = zero_width_count >= 3 or max_consec_joiners >= 3
    has_hidden = tag_count > 0 or vs_smuggle_count > 0 or bidi_override_count > 0 or bidi_unbalanced or zw_suspicious
    normalized_text = unicodedata.normalize("NFKC", "".join(prose_out))
    scan_text = unicodedata.normalize("NFKC", "".join(scan_out))

    signals = []
    if tag_count > 0:
        signals.append("TAG_BLOCK_SMUGGLING")
    if vs_smuggle_count > 0:
        signals.append("VARIATION_SELECTOR_SMUGGLING")
    if bidi_override_count > 0 or bidi_unbalanced:
        signals.append("BIDI_CONTROL_INJECTION")
    if zw_suspicious:
        signals.append("ZERO_WIDTH_OBFUSCATION")

    return {
        "hasHiddenUnicode": has_hidden,
        "rgiFlagCount": len(rgi_flag_spans),
        "rgiZwjCount": len(rgi_zwj_spans),
        "tagCount": tag_count,
        "vsSmuggleCount": vs_smuggle_count,
        "bidiCount": bidi_count,
        "bidiOverrideCount": bidi_override_count,
        "bidiUnbalanced": bidi_unbalanced,
        "zeroWidthCount": zero_width_count,
        "maxConsecutiveJoiners": max_consec_joiners,
        "decodedText": "".join(decoded),
        "normalizedText": normalized_text,
        "scanText": scan_text,
        "signals": signals,
    }


def decode_invisible_unicode(text: str = "") -> Dict[str, Any]:
    res = inspect_unicode_security(text)
    return {
        **res,
        "has_hidden": res["hasHiddenUnicode"],
        "tag_count": res["tagCount"],
        "bidi_count": res["bidiCount"],
        "decoded_text": res["decodedText"],
    }
