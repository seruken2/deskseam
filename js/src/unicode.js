// 5-Stage Unicode Security Pipeline with UTS #51 RGI Emoji Flag Tag Exemption
// Pure ESM (zero node:* imports).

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

function inSpans(idx, spans) {
  for (const sp of spans) {
    if (idx >= sp.start && idx < sp.end) return true;
  }
  return false;
}

const ZERO_WIDTH_CPS = new Set([0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0xfeff, 0x2060]);
const BIDI_OPEN_CPS = new Set([0x202a, 0x202b, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068]);
const BIDI_CLOSE_CPS = new Set([0x202c, 0x2069]);

export function inspectUnicodeSecurity(text = "") {
  const s = String(text || "");
  // Stage 1: Identify and exempt valid UTS #51 RGI Emoji Flag Tag Sequences
  const rgiSpans = findRgiFlagSpans(s);

  let tagCount = 0;
  let vsSmuggleCount = 0;
  let bidiCount = 0;
  let bidiDepth = 0;
  let bidiMinDepth = 0;
  let zeroWidthCount = 0;
  let decodedTagPayload = "";
  let consecutiveVs = 0;

  let utf16Offset = 0;
  const strippedForNfkc = [];

  for (const ch of s) {
    const cp = ch.codePointAt(0);
    const charLen = ch.length;
    const isExemptRgi = inSpans(utf16Offset, rgiSpans);

    if (isExemptRgi) {
      strippedForNfkc.push(ch);
      consecutiveVs = 0;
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
      utf16Offset += charLen;
      continue;
    }

    // Stage 3: Variation Selector smuggling (runs >= 2 of FE00..FE0F or E0100..E01EF)
    if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)) {
      consecutiveVs += 1;
      if (consecutiveVs >= 2) {
        vsSmuggleCount += 1;
      }
      utf16Offset += charLen;
      continue;
    }
    consecutiveVs = 0;

    // Stage 4: BiDi override/isolate controls
    if (BIDI_OPEN_CPS.has(cp) || BIDI_CLOSE_CPS.has(cp) || cp === 0x061c) {
      bidiCount += 1;
      if (BIDI_OPEN_CPS.has(cp)) bidiDepth += 1;
      if (BIDI_CLOSE_CPS.has(cp)) {
        bidiDepth -= 1;
        bidiMinDepth = Math.min(bidiMinDepth, bidiDepth);
      }
      utf16Offset += charLen;
      continue;
    }

    // Stage 5: Zero-width obfuscators
    if (ZERO_WIDTH_CPS.has(cp)) {
      zeroWidthCount += 1;
      utf16Offset += charLen;
      continue;
    }

    strippedForNfkc.push(ch);
    utf16Offset += charLen;
  }

  const bidiUnbalanced = bidiDepth !== 0 || bidiMinDepth < 0 || bidiCount > 0;
  const zeroWidthSuspicious = zeroWidthCount >= 3;
  const hasHiddenUnicode =
    tagCount > 0 || vsSmuggleCount > 0 || bidiCount > 0 || zeroWidthSuspicious;

  // Normalized clean text with NFKC folding (strips invisible obfuscators)
  const normalizedText = strippedForNfkc.join("").normalize("NFKC");

  const signals = [];
  if (tagCount > 0) signals.push("TAG_BLOCK_SMUGGLING");
  if (vsSmuggleCount > 0) signals.push("VARIATION_SELECTOR_SMUGGLING");
  if (bidiCount > 0) signals.push("BIDI_CONTROL_INJECTION");
  if (zeroWidthSuspicious) signals.push("ZERO_WIDTH_OBFUSCATION");

  return {
    hasHiddenUnicode,
    rgiFlagCount: rgiSpans.length,
    tagCount,
    vsSmuggleCount,
    bidiCount,
    bidiUnbalanced,
    zeroWidthCount,
    decodedText: decodedTagPayload,
    normalizedText,
    signals,
  };
}

export function decodeInvisibleUnicode(text = "") {
  return inspectUnicodeSecurity(text);
}
