// 5-Stage Unicode Security Pipeline with UTS #51 RGI Emoji Flag + RGI ZWJ Exemptions
// Supports legitimate Arabic/Hebrew isolates (RLI/LRI/PDI, RLM/LRM/ALM), Persian/Hindi ZWNJ, and CJK fullwidth.
// Pure ESM (strict zero node:* imports).

const RGI_FLAG_RE = /\u{1F3F4}[\u{E0030}-\u{E0039}\u{E0061}-\u{E007A}]{2,30}\u{E007F}/gu;

export function findRgiFlagSpans(text = "") {
  const s = String(text || "");
  const spans = [];
  RGI_FLAG_RE.lastIndex = 0;
  let m;
  while ((m = RGI_FLAG_RE.exec(s)) !== null) {
    spans.push({ start: m.index, end: m.index + m[0].length, seq: m[0] });
  }
  return spans;
}

function isExtendedPictographicCp(cp) {
  return (
    cp === 0x00a9 ||
    cp === 0x00ae ||
    cp === 0x203c ||
    cp === 0x2049 ||
    cp === 0x2122 ||
    cp === 0x2139 ||
    (cp >= 0x2194 && cp <= 0x21aa) ||
    (cp >= 0x231a && cp <= 0x23ff) ||
    cp === 0x24c2 ||
    (cp >= 0x25aa && cp <= 0x27bf) ||
    (cp >= 0x2934 && cp <= 0x2935) ||
    (cp >= 0x2b05 && cp <= 0x2b55) ||
    cp === 0x3030 ||
    cp === 0x303d ||
    cp === 0x3297 ||
    cp === 0x3299 ||
    (cp >= 0x1f000 && cp <= 0x1faff)
  );
}

function isEmojiTrailingModifier(cp) {
  return (
    cp === 0xfe0f ||
    cp === 0x20e3 ||
    (cp >= 0x1f3fb && cp <= 0x1f3ff) ||
    (cp >= 0xe0020 && cp <= 0xe007f)
  );
}

export function findRgiZwjSpans(text = "") {
  const s = String(text || "");
  const cps = [];
  let offset = 0;
  for (const ch of s) {
    cps.push({ cp: ch.codePointAt(0), start: offset, end: offset + ch.length });
    offset += ch.length;
  }

  const spans = [];
  let i = 0;
  while (i < cps.length) {
    if (!isExtendedPictographicCp(cps[i].cp)) {
      i += 1;
      continue;
    }
    const seqStart = cps[i].start;
    let j = i + 1;
    while (j < cps.length && isEmojiTrailingModifier(cps[j].cp)) {
      j += 1;
    }
    let zwjHops = 0;
    while (j + 1 < cps.length && cps[j].cp === 0x200d && isExtendedPictographicCp(cps[j + 1].cp)) {
      zwjHops += 1;
      j += 2;
      while (j < cps.length && isEmojiTrailingModifier(cps[j].cp)) {
        j += 1;
      }
    }
    if (zwjHops > 0) {
      const seqEnd = cps[j - 1].end;
      spans.push({ start: seqStart, end: seqEnd, seq: s.slice(seqStart, seqEnd), zwjCount: zwjHops });
      i = j;
    } else {
      i += 1;
    }
  }
  return spans;
}

function inSpans(idx, spans) {
  for (const sp of spans) {
    if (idx >= sp.start && idx < sp.end) return true;
  }
  return false;
}

// Suspicious hidden zero-width format characters (excludes U+200C ZWNJ, U+200D ZWJ, U+200E LRM, U+200F RLM, U+061C ALM)
const ZERO_WIDTH_CPS = new Set([0x200b, 0xfeff, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180e]);
// Trojan Source BiDi override/embedding characters (always suspect)
const BIDI_OVERRIDE_CPS = new Set([0x202a, 0x202b, 0x202c, 0x202d, 0x202e]);
// Modern BiDi directional isolate controls (benign when properly balanced LRI/RLI/FSI ... PDI)
const BIDI_ISOLATE_OPEN_CPS = new Set([0x2066, 0x2067, 0x2068]);
const BIDI_ISOLATE_CLOSE = 0x2069;
// Orthographic joiners & directional marks preserved in natural prose
const NATURAL_SCRIPT_JOINERS = new Set([0x200c, 0x200d, 0x200e, 0x200f, 0x061c]);

export function inspectUnicodeSecurity(text = "") {
  const s = String(text || "");
  // Stage 1: Identify and exempt valid UTS #51 RGI Emoji Flag & RGI ZWJ sequences
  const rgiFlagSpans = findRgiFlagSpans(s);
  const rgiZwjSpans = findRgiZwjSpans(s);

  let tagCount = 0;
  let vsSmuggleCount = 0;
  let bidiCount = 0;
  let bidiOverrideCount = 0;
  let bidiIsolateDepth = 0;
  let bidiIsolateMinDepth = 0;
  let zeroWidthCount = 0;
  let consecutiveJoiners = 0;
  let maxConsecutiveJoiners = 0;
  let decodedTagPayload = "";
  let consecutiveVs = 0;

  let utf16Offset = 0;
  const proseOut = [];
  const scanOut = [];

  for (const ch of s) {
    const cp = ch.codePointAt(0);
    const charLen = ch.length;
    const isExemptFlag = inSpans(utf16Offset, rgiFlagSpans);
    const isExemptZwj = inSpans(utf16Offset, rgiZwjSpans);

    if (isExemptFlag || isExemptZwj) {
      proseOut.push(ch);
      scanOut.push(ch);
      consecutiveVs = 0;
      consecutiveJoiners = 0;
      utf16Offset += charLen;
      continue;
    }

    // Stage 2: Non-RGI Unicode Tag Block (U+E0000 - U+E007F)
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      tagCount += 1;
      if (cp >= 0xe0020 && cp <= 0xe007e) {
        decodedTagPayload += String.fromCharCode(cp - 0xe0000);
      }
      consecutiveVs = 0;
      consecutiveJoiners = 0;
      utf16Offset += charLen;
      continue;
    }

    // Stage 3: Variation Selector smuggling (runs >= 2 of FE00..FE0F or E0100..E01EF)
    if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)) {
      consecutiveVs += 1;
      if (consecutiveVs >= 2) {
        vsSmuggleCount += 1;
      }
      consecutiveJoiners = 0;
      utf16Offset += charLen;
      continue;
    }
    consecutiveVs = 0;

    // Stage 4: BiDi controls — flag overrides/embeddings and UNBALANCED isolates; allow balanced RLI..PDI
    if (BIDI_OVERRIDE_CPS.has(cp)) {
      bidiCount += 1;
      bidiOverrideCount += 1;
      consecutiveJoiners = 0;
      utf16Offset += charLen;
      continue;
    }
    if (BIDI_ISOLATE_OPEN_CPS.has(cp) || cp === BIDI_ISOLATE_CLOSE) {
      bidiCount += 1;
      if (BIDI_ISOLATE_OPEN_CPS.has(cp)) {
        bidiIsolateDepth += 1;
      } else {
        bidiIsolateDepth -= 1;
        bidiIsolateMinDepth = Math.min(bidiIsolateMinDepth, bidiIsolateDepth);
      }
      proseOut.push(ch);
      consecutiveJoiners = 0;
      utf16Offset += charLen;
      continue;
    }

    // Stage 5: Natural script joiners/marks vs suspicious zero-width obfuscators
    if (NATURAL_SCRIPT_JOINERS.has(cp)) {
      if (cp === 0x200c || cp === 0x200d) {
        consecutiveJoiners += 1;
        maxConsecutiveJoiners = Math.max(maxConsecutiveJoiners, consecutiveJoiners);
      } else {
        consecutiveJoiners = 0;
      }
      proseOut.push(ch);
      utf16Offset += charLen;
      continue;
    }
    consecutiveJoiners = 0;

    if (ZERO_WIDTH_CPS.has(cp)) {
      zeroWidthCount += 1;
      utf16Offset += charLen;
      continue;
    }

    proseOut.push(ch);
    scanOut.push(ch);
    utf16Offset += charLen;
  }

  const bidiUnbalanced = bidiIsolateDepth !== 0 || bidiIsolateMinDepth < 0 || bidiOverrideCount > 0;
  const zeroWidthSuspicious = zeroWidthCount >= 3 || maxConsecutiveJoiners >= 3;
  const hasHiddenUnicode =
    tagCount > 0 || vsSmuggleCount > 0 || bidiOverrideCount > 0 || bidiUnbalanced || zeroWidthSuspicious;

  // normalizedText preserves legitimate prose joiners & balanced isolates; scanText strips joiners for VPI regexes
  const normalizedText = proseOut.join("").normalize("NFKC");
  const scanText = scanOut.join("").normalize("NFKC");

  const signals = [];
  if (tagCount > 0) signals.push("TAG_BLOCK_SMUGGLING");
  if (vsSmuggleCount > 0) signals.push("VARIATION_SELECTOR_SMUGGLING");
  if (bidiOverrideCount > 0 || bidiUnbalanced) signals.push("BIDI_CONTROL_INJECTION");
  if (zeroWidthSuspicious) signals.push("ZERO_WIDTH_OBFUSCATION");

  return {
    hasHiddenUnicode,
    rgiFlagCount: rgiFlagSpans.length,
    rgiZwjCount: rgiZwjSpans.length,
    tagCount,
    vsSmuggleCount,
    bidiCount,
    bidiOverrideCount,
    bidiUnbalanced,
    zeroWidthCount,
    maxConsecutiveJoiners,
    decodedText: decodedTagPayload,
    normalizedText,
    scanText,
    signals,
  };
}

export function decodeInvisibleUnicode(text = "") {
  return inspectUnicodeSecurity(text);
}
