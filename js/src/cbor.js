// Pure-JS RFC 8949 Section 4.2 Core Deterministic CBOR Encoder
// Strict zero node:* imports; produces byte-for-byte identical output to python/deskseam/cbor.py.

function encodeUintArg(majorType, n) {
  const mt = majorType << 5;
  if (n < 24) return Uint8Array.from([mt | n]);
  if (n <= 0xff) return Uint8Array.from([mt | 24, n]);
  if (n <= 0xffff) return Uint8Array.from([mt | 25, (n >>> 8) & 0xff, n & 0xff]);
  if (n <= 0xffffffff) {
    return Uint8Array.from([mt | 26, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
  }
  const big = BigInt(n);
  const out = new Uint8Array(9);
  out[0] = mt | 27;
  const dv = new DataView(out.buffer);
  dv.setBigUint64(1, big, false);
  return out;
}

function encodeFloat16Bits(val) {
  const buf = new ArrayBuffer(4);
  const dv = new DataView(buf);
  dv.setFloat32(0, val, false);
  const bits = dv.getUint32(0, false);
  const sign = (bits >>> 16) & 0x8000;
  const exp = ((bits >>> 23) & 0xff) - 127;
  const mant = bits & 0x7fffff;

  if (Number.isNaN(val)) return 0x7e00;
  if (exp === 128) return sign | 0x7c00 | (mant ? 0x0200 : 0);
  if (exp > 15) return null;
  if (exp >= -14) {
    if ((mant & 0x1fff) !== 0) return null;
    return sign | ((exp + 15) << 10) | (mant >>> 13);
  }
  if (exp >= -24) {
    const fullMant = 0x800000 | mant;
    const shift = 14 - exp - 1;
    if ((fullMant & ((1 << shift) - 1)) !== 0) return null;
    return sign | (fullMant >>> shift);
  }
  return null;
}

function encodeNumber(val) {
  if (!Number.isFinite(val)) return Uint8Array.from([0xf6]);
  if (Object.is(val, -0) || val === 0) return Uint8Array.from([0x00]);
  if (Number.isInteger(val) && Math.abs(val) <= 0x1fffffffffffff) {
    if (val >= 0) return encodeUintArg(0, val);
    return encodeUintArg(1, -1 - val);
  }
  // Shortest lossless IEEE 754 float (f16 -> f32 -> f64 per RFC 8949 s4.2.1)
  const f16 = encodeFloat16Bits(val);
  if (f16 !== null) {
    return Uint8Array.from([0xf9, (f16 >>> 8) & 0xff, f16 & 0xff]);
  }
  if (Math.fround(val) === val) {
    const out = new Uint8Array(5);
    out[0] = 0xfa;
    new DataView(out.buffer).setFloat32(1, val, false);
    return out;
  }
  const out = new Uint8Array(9);
  out[0] = 0xfb;
  new DataView(out.buffer).setFloat64(1, val, false);
  return out;
}

function concatBytes(chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const res = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    res.set(c, off);
    off += c.length;
  }
  return res;
}

function compareBytesLex(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

export function encodeCanonicalCbor(value) {
  if (value === null || value === undefined) return Uint8Array.from([0xf6]);
  if (value === false) return Uint8Array.from([0xf4]);
  if (value === true) return Uint8Array.from([0xf5]);
  if (typeof value === "number") return encodeNumber(value);
  if (typeof value === "string") {
    const utf8 = new TextEncoder().encode(value);
    return concatBytes([encodeUintArg(3, utf8.length), utf8]);
  }
  if (value instanceof Uint8Array) {
    return concatBytes([encodeUintArg(2, value.length), value]);
  }
  if (Array.isArray(value)) {
    const head = encodeUintArg(4, value.length);
    const items = value.map((v) => encodeCanonicalCbor(v));
    return concatBytes([head, ...items]);
  }
  if (typeof value === "object") {
    const entries = Object.entries(value)
      .filter(([, v]) => v !== undefined)
      .map(([k, v]) => ({
        kBytes: encodeCanonicalCbor(String(k)),
        vBytes: encodeCanonicalCbor(v),
      }));
    entries.sort((a, b) => compareBytesLex(a.kBytes, b.kBytes));
    const head = encodeUintArg(5, entries.length);
    const body = [];
    for (const e of entries) {
      body.push(e.kBytes, e.vBytes);
    }
    return concatBytes([head, ...body]);
  }
  return encodeCanonicalCbor(String(value));
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function canonicalCborHex(value) {
  return bytesToHex(encodeCanonicalCbor(value));
}
