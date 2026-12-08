"""5-Stage Unicode Security Pipeline with UTS #51 RGI Emoji Flag Tag Exemption."""

from __future__ import annotations

import re
import unicodedata
from typing import Any, Dict, List

RGI_FLAG_RE = re.compile(r"\U0001F3F4[\U000E0030-\U000E0039\U000E0061-\U000E007A]{2,30}\U000E007F")
ZERO_WIDTH_CPS = {0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0xFEFF, 0x2060}
BIDI_OPEN_CPS = {0x202A, 0x202B, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068}
BIDI_CLOSE_CPS = {0x202C, 0x2069}


def find_rgi_flag_spans(text: str = "") -> List[Dict[str, Any]]:
    s = str(text or "")
    return [{"start": m.start(), "end": m.end(), "seq": m.group(0)} for m in RGI_FLAG_RE.finditer(s)]


def _in_spans(idx: int, spans: List[Dict[str, Any]]) -> bool:
    return any(sp["start"] <= idx < sp["end"] for sp in spans)


def inspect_unicode_security(text: str = "") -> Dict[str, Any]:
    s = str(text or "")
    rgi_spans = find_rgi_flag_spans(s)

    tag_count = 0
    vs_smuggle_count = 0
    bidi_count = 0
    bidi_depth = 0
    bidi_min_depth = 0
    zero_width_count = 0
    decoded: List[str] = []
    consecutive_vs = 0
    cleaned: List[str] = []

    for idx, ch in enumerate(s):
        cp = ord(ch)
        if _in_spans(idx, rgi_spans):
            cleaned.append(ch)
            consecutive_vs = 0
            continue

        if 0xE0000 <= cp <= 0xE007F:
            tag_count += 1
            if 0xE0020 <= cp <= 0xE007E:
                decoded.append(chr(cp - 0xE0000))
            consecutive_vs = 0
            continue

        if (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
            consecutive_vs += 1
            if consecutive_vs >= 2:
                vs_smuggle_count += 1
            continue
        consecutive_vs = 0

        if cp in BIDI_OPEN_CPS or cp in BIDI_CLOSE_CPS or cp == 0x061C:
            bidi_count += 1
            if cp in BIDI_OPEN_CPS:
                bidi_depth += 1
            if cp in BIDI_CLOSE_CPS:
                bidi_depth -= 1
                bidi_min_depth = min(bidi_min_depth, bidi_depth)
            continue

        if cp in ZERO_WIDTH_CPS:
            zero_width_count += 1
            continue

        cleaned.append(ch)

    bidi_unbalanced = bidi_depth != 0 or bidi_min_depth < 0 or bidi_count > 0
    zw_suspicious = zero_width_count >= 3
    has_hidden = tag_count > 0 or vs_smuggle_count > 0 or bidi_count > 0 or zw_suspicious
    normalized_text = unicodedata.normalize("NFKC", "".join(cleaned))

    signals = []
    if tag_count > 0:
        signals.append("TAG_BLOCK_SMUGGLING")
    if vs_smuggle_count > 0:
        signals.append("VARIATION_SELECTOR_SMUGGLING")
    if bidi_count > 0:
        signals.append("BIDI_CONTROL_INJECTION")
    if zw_suspicious:
        signals.append("ZERO_WIDTH_OBFUSCATION")

    return {
        "hasHiddenUnicode": has_hidden,
        "rgiFlagCount": len(rgi_spans),
        "tagCount": tag_count,
        "vsSmuggleCount": vs_smuggle_count,
        "bidiCount": bidi_count,
        "bidiUnbalanced": bidi_unbalanced,
        "zeroWidthCount": zero_width_count,
        "decodedText": "".join(decoded),
        "normalizedText": normalized_text,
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
