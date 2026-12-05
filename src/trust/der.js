// Strict ASN.1 DER reader.
// Every element carries exact byte ranges into the caller's original buffer so signatures are
// verified over peer-supplied slices without re-encoding. BER flexibilities are rejected.

import { CertificateError, codes } from '../errors.js';

/** Universal tag numbers we name in errors and match on. */
export const TAG = {
  BOOLEAN: 1,
  INTEGER: 2,
  BIT_STRING: 3,
  OCTET_STRING: 4,
  NULL: 5,
  OID: 6,
  ENUMERATED: 10,
  UTF8_STRING: 12,
  SEQUENCE: 16,
  SET: 17,
  NUMERIC_STRING: 18,
  PRINTABLE_STRING: 19,
  TELETEX_STRING: 20,
  IA5_STRING: 22,
  UTC_TIME: 23,
  GENERALIZED_TIME: 24,
  VISIBLE_STRING: 26,
  BMP_STRING: 30,
};

export const CLS = { UNIVERSAL: 0, APPLICATION: 1, CONTEXT: 2, PRIVATE: 3 };

const TAG_NAME = Object.fromEntries(Object.entries(TAG).map(([k, v]) => [v, k]));

/**
 * One decoded tag-length-value element, as byte ranges into the original buffer.
 * @typedef {object} Tlv
 * @property {number} cls tag class, per {@link CLS}
 * @property {boolean} constructed
 * @property {number} tag tag number, high-tag-number form already decoded
 * @property {number} start offset of the first header byte
 * @property {number} headerLen tag + length octets
 * @property {number} contentStart
 * @property {number} contentEnd
 * @property {number} end one past the element; equals contentEnd for every legal DER element
 */

/**
 * Describe a tag for error messages: "SEQUENCE", "[0]", "APPLICATION 3".
 * @param {number} cls
 * @param {number} tag
 * @returns {string}
 */
export function tagName(cls, tag) {
  if (cls === CLS.UNIVERSAL) return TAG_NAME[tag] ?? `UNIVERSAL ${tag}`;
  if (cls === CLS.CONTEXT) return `[${tag}]`;
  return `${cls === CLS.APPLICATION ? 'APPLICATION' : 'PRIVATE'} ${tag}`;
}

/**
 * @param {number} offset
 * @param {string} message
 * @returns {CertificateError}
 */
export function parseError(offset, message) {
  return new CertificateError(codes.CERT_PARSE, `DER at offset ${offset}: ${message}`, { offset });
}

/**
 * Read one TLV starting at `offset` as byte ranges into `bytes`.
 * @param {Uint8Array} bytes
 * @param {number} offset
 * @returns {Tlv}
 */
export function readTlv(bytes, offset) {
  const len = bytes.byteLength;
  if (offset >= len) throw parseError(offset, `element expected but buffer ends at ${len}`);
  const first = bytes[offset];
  const cls = first >> 6;
  const constructed = (first & 0x20) !== 0;
  let tag = first & 0x1f;
  let p = offset + 1;
  if (tag === 0x1f) {
    tag = 0;
    if (p < len && bytes[p] === 0x80) {
      throw parseError(p, 'non-minimal multi-byte tag number (leading 0x80)');
    }
    for (let i = 0; ; i++) {
      if (p >= len) throw parseError(p, 'truncated multi-byte tag number');
      if (i >= 4) throw parseError(p, 'tag number wider than 28 bits, refusing');
      const b = bytes[p++];
      tag = tag * 128 + (b & 0x7f);
      if ((b & 0x80) === 0) break;
    }
    if (tag < 0x1f) throw parseError(offset, `tag ${tag} used high-tag-number form unnecessarily`);
  }
  if (p >= len) throw parseError(p, `length byte expected but buffer ends at ${len}`);
  const l0 = bytes[p++];
  let contentLen;
  if (l0 < 0x80) {
    contentLen = l0;
  } else if (l0 === 0x80) {
    throw parseError(p - 1, 'indefinite length is not allowed in DER');
  } else if (l0 === 0xff) {
    throw parseError(p - 1, 'reserved length byte 0xff');
  } else {
    const n = l0 & 0x7f;
    if (n > 4) throw parseError(p - 1, `length of length ${n} bytes, refusing (> 4)`);
    if (p + n > len) throw parseError(p, 'truncated long-form length');
    if (bytes[p] === 0x00) {
      throw parseError(p, 'non-minimal length encoding (leading zero length byte)');
    }
    contentLen = 0;
    for (let i = 0; i < n; i++) contentLen = contentLen * 256 + bytes[p + i];
    p += n;
    if (contentLen < 0x80) {
      throw parseError(offset, `non-minimal length encoding (long form for length ${contentLen})`);
    }
  }
  const contentStart = p;
  const contentEnd = contentStart + contentLen;
  if (contentEnd > len) {
    throw parseError(
      offset,
      `${tagName(cls, tag)} content of ${contentLen} bytes runs past end of buffer ` +
        `(${contentEnd} > ${len})`,
    );
  }
  return {
    cls,
    constructed,
    tag,
    start: offset,
    headerLen: contentStart - offset,
    contentStart,
    contentEnd,
    end: contentEnd,
  };
}

/** The content bytes of a TLV, as a subarray of the original buffer. */
/** @type {(bytes: Uint8Array, tlv: Tlv) => Uint8Array} */
export const content = (bytes, tlv) => bytes.subarray(tlv.contentStart, tlv.contentEnd);

/** The full element (tag + length + content), as a subarray of the original buffer. */
/** @type {(bytes: Uint8Array, tlv: Tlv) => Uint8Array} */
export const element = (bytes, tlv) => bytes.subarray(tlv.start, tlv.end);

/**
 * Assert a TLV has the given shape, throwing a descriptive DER error on mismatch.
 * @param {Tlv} tlv
 * @param {{ cls?: number, tag: number, constructed?: boolean }} shape
 * @param {string} what
 * @returns {Tlv}
 */
export function expectTlv(tlv, { cls = CLS.UNIVERSAL, tag, constructed }, what) {
  const wrongShape = constructed !== undefined && tlv.constructed !== constructed;
  if (tlv.cls !== cls || tlv.tag !== tag || wrongShape) {
    const wanted = constructed === undefined ? '' : constructed ? ' (constructed)' : ' (primitive)';
    throw parseError(
      tlv.start,
      `expected ${tagName(cls, tag)}${wanted} for ${what}, ` +
        `got ${tagName(tlv.cls, tlv.tag)} (${tlv.constructed ? 'constructed' : 'primitive'})`,
    );
  }
  return tlv;
}

/**
 * Read a TLV and require it to be a constructed SEQUENCE.
 * @param {Uint8Array} bytes
 * @param {number} offset
 * @param {string} [what]
 * @returns {Tlv}
 */
export function readSequence(bytes, offset, what = 'SEQUENCE') {
  return expectTlv(readTlv(bytes, offset), { tag: TAG.SEQUENCE, constructed: true }, what);
}

/**
 * Parse the immediate children of a constructed element, requiring them to fill it exactly.
 * @param {Uint8Array} bytes
 * @param {Tlv} tlv
 * @param {string} [what]
 * @returns {Tlv[]}
 */
export function children(bytes, tlv, what = tagName(tlv.cls, tlv.tag)) {
  if (!tlv.constructed) {
    throw parseError(tlv.start, `${what} must be constructed to have children`);
  }
  const out = [];
  let p = tlv.contentStart;
  while (p < tlv.contentEnd) {
    const child = readTlv(bytes, p);
    if (child.end > tlv.contentEnd) {
      throw parseError(
        child.start,
        `child overruns enclosing ${what} (ends ${child.end} > ${tlv.contentEnd})`,
      );
    }
    out.push(child);
    p = child.end;
  }
  return out;
}

/**
 * Read the single top-level element and reject trailing bytes after it.
 * @param {Uint8Array} bytes
 * @param {string} [what]
 * @returns {Tlv}
 */
export function readAll(bytes, what = 'top-level element') {
  const tlv = readTlv(bytes, 0);
  if (tlv.end !== bytes.byteLength) {
    throw parseError(tlv.end, `${bytes.byteLength - tlv.end} trailing bytes after ${what}`);
  }
  return tlv;
}

/**
 * Read a single top-level constructed SEQUENCE and reject trailing bytes.
 * @param {Uint8Array} bytes
 * @param {string} [what]
 * @returns {Tlv}
 */
export function readAllSequence(bytes, what = 'SEQUENCE') {
  return expectTlv(readAll(bytes, what), { tag: TAG.SEQUENCE, constructed: true }, what);
}

/**
 * Unwrap an EXPLICIT context-tagged wrapper: requires constructed and exactly one inner TLV.
 * @param {Uint8Array} bytes
 * @param {Tlv} wrap
 * @param {string} what
 * @returns {Tlv}
 */
export function readExplicit(bytes, wrap, what) {
  if (!wrap.constructed) {
    throw parseError(wrap.start, `${what} must be constructed (EXPLICIT)`);
  }
  if (wrap.contentStart === wrap.contentEnd) {
    throw parseError(wrap.start, `empty EXPLICIT wrapper for ${what}`);
  }
  const inner = readTlv(bytes, wrap.contentStart);
  if (inner.end !== wrap.contentEnd) {
    throw parseError(inner.end, `trailing bytes in ${what}`);
  }
  return inner;
}

/**
 * Read an EXPLICIT-wrapped `SEQUENCE OF Extension`, rejecting empty lists, explicit
 * `critical FALSE`, and duplicate OIDs.
 * @param {Uint8Array} bytes
 * @param {Tlv} wrapper
 * @param {string} [what]
 * @returns {Array<{ oid: string, critical: boolean, valueBytes: Uint8Array, tlv: Tlv }>}
 */
export function readExtensions(bytes, wrapper, what = 'Extensions') {
  const listTlv = readExplicit(bytes, wrapper, what);
  expectTlv(listTlv, { tag: TAG.SEQUENCE, constructed: true }, what);
  const extTlvs = children(bytes, listTlv, what);
  if (extTlvs.length === 0) throw parseError(listTlv.start, `empty ${what} sequence`);
  const seen = new Set();
  const out = [];
  for (const extTlv of extTlvs) {
    expectTlv(extTlv, { tag: TAG.SEQUENCE, constructed: true }, 'Extension');
    const parts = children(bytes, extTlv, 'Extension');
    if (parts.length < 2 || parts.length > 3) {
      throw parseError(extTlv.start, 'Extension must be { extnID, critical?, extnValue }');
    }
    const oid = readOid(bytes, parts[0], 'extnID');
    let critical = false;
    if (parts.length === 3) {
      critical = readBoolean(bytes, parts[1], 'critical');
      if (!critical) throw parseError(parts[1].start, 'critical FALSE must be omitted in DER');
    }
    const valueTlv = parts[parts.length - 1];
    expectTlv(valueTlv, { tag: TAG.OCTET_STRING, constructed: false }, 'extnValue');
    if (seen.has(oid)) throw parseError(extTlv.start, `duplicate extension ${oid} in ${what}`);
    seen.add(oid);
    out.push({ oid, critical, valueBytes: content(bytes, valueTlv), tlv: extTlv });
  }
  return out;
}

/**
 * INTEGER: enforces DER minimality; `value` is null when negative or wider than safe JS integers.
 * @param {Uint8Array} bytes
 * @param {Tlv} tlv
 * @param {string} [what]
 * @returns {{ bytes: Uint8Array, value: number | null, negative: boolean }}
 */
export function readInteger(bytes, tlv, what = 'INTEGER') {
  expectTlv(tlv, { tag: TAG.INTEGER, constructed: false }, what);
  const c = content(bytes, tlv);
  if (c.byteLength === 0) throw parseError(tlv.start, `empty ${what}`);
  if (c.byteLength > 1) {
    if (c[0] === 0x00 && c[1] < 0x80) {
      throw parseError(tlv.start, `non-minimal ${what} encoding (leading 0x00)`);
    }
    if (c[0] === 0xff && c[1] >= 0x80) {
      throw parseError(tlv.start, `non-minimal ${what} encoding (leading 0xff)`);
    }
  }
  const negative = (c[0] & 0x80) !== 0;
  let value = null;
  if (!negative && (c.byteLength < 7 || (c.byteLength === 7 && c[0] < 0x20))) {
    value = 0;
    for (let i = 0; i < c.byteLength; i++) value = value * 256 + c[i];
  }
  return { bytes: c, value, negative };
}

/**
 * OBJECT IDENTIFIER to dotted string. Rejects non-minimal base-128 sub-identifiers and overflows.
 * @param {Uint8Array} bytes
 * @param {Tlv} tlv
 * @param {string} [what]
 * @returns {string}
 */
export function readOid(bytes, tlv, what = 'OBJECT IDENTIFIER') {
  expectTlv(tlv, { tag: TAG.OID, constructed: false }, what);
  const c = content(bytes, tlv);
  if (c.byteLength === 0) throw parseError(tlv.start, `empty ${what}`);
  const arcs = [0, 0];
  let hasFirst = false;
  let value = 0;
  let inSub = false;
  for (let i = 0; i < c.byteLength; i++) {
    const b = c[i];
    if (!inSub && b === 0x80) {
      throw parseError(tlv.contentStart + i, `non-minimal sub-identifier in ${what} (leading 0x80)`);
    }
    inSub = true;
    // 0x3fffffffffff = 2^46 - 1; (2^46 - 1) * 128 + 127 = 2^53 - 1 = Number.MAX_SAFE_INTEGER.
    if (value > 0x3fffffffffff) {
      throw parseError(tlv.contentStart + i, `sub-identifier in ${what} too large, refusing`);
    }
    value = value * 128 + (b & 0x7f);
    if ((b & 0x80) === 0) {
      if (!hasFirst) {
        const x = value < 40 ? 0 : value < 80 ? 1 : 2;
        arcs[0] = x;
        arcs[1] = value - x * 40;
        hasFirst = true;
      } else {
        arcs.push(value);
      }
      value = 0;
      inSub = false;
    }
  }
  if (inSub) throw parseError(tlv.end, `truncated sub-identifier in ${what}`);
  return arcs.join('.');
}

/**
 * BIT STRING: unused-bit count + payload, enforcing zero padding bits.
 * @param {Uint8Array} bytes
 * @param {Tlv} tlv
 * @param {string} [what]
 * @returns {{ unusedBits: number, bytes: Uint8Array }}
 */
export function readBitString(bytes, tlv, what = 'BIT STRING') {
  expectTlv(tlv, { tag: TAG.BIT_STRING, constructed: false }, what);
  const c = content(bytes, tlv);
  if (c.byteLength === 0) throw parseError(tlv.start, `empty ${what} (missing unused-bits byte)`);
  const unusedBits = c[0];
  if (unusedBits > 7) {
    throw parseError(tlv.contentStart, `${what} unused-bits ${unusedBits} > 7`);
  }
  if (c.byteLength === 1 && unusedBits !== 0) {
    throw parseError(tlv.contentStart, `${what} with no payload must have 0 unused bits`);
  }
  if (unusedBits > 0 && (c[c.byteLength - 1] & ((1 << unusedBits) - 1)) !== 0) {
    throw parseError(tlv.end - 1, `${what} padding bits are not zero`);
  }
  return { unusedBits, bytes: c.subarray(1) };
}

/**
 * BOOLEAN. DER requires exactly 0x00 or 0xff.
 * @param {Uint8Array} bytes
 * @param {Tlv} tlv
 * @param {string} [what]
 * @returns {boolean}
 */
export function readBoolean(bytes, tlv, what = 'BOOLEAN') {
  expectTlv(tlv, { tag: TAG.BOOLEAN, constructed: false }, what);
  const c = content(bytes, tlv);
  if (c.byteLength !== 1) throw parseError(tlv.start, `${what} must be 1 byte, got ${c.byteLength}`);
  if (c[0] !== 0x00 && c[0] !== 0xff) {
    throw parseError(tlv.contentStart, `${what} must be 0x00 or 0xff in DER, got 0x${c[0].toString(16)}`);
  }
  return c[0] === 0xff;
}

const isDigit = (b) => b >= 0x30 && b <= 0x39;
const DAYS_IN_MONTH = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

function timeError(tlv, kind, raw) {
  let text = '';
  for (let i = 0; i < raw.byteLength; i++) text += String.fromCharCode(raw[i]);
  return parseError(tlv.start, `malformed ${kind} "${text}"`);
}

function daysInMonth(y, m) {
  if (m === 2 && y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0)) return 29;
  return DAYS_IN_MONTH[m - 1];
}

function readAsn1Time(bytes, tlv, expectedTag, digitCount, what) {
  expectTlv(tlv, { tag: expectedTag, constructed: false }, what);
  const c = content(bytes, tlv);
  if (c.byteLength !== digitCount + 1 || c[digitCount] !== 0x5a /* Z */) {
    throw timeError(tlv, what, c);
  }
  for (let i = 0; i < digitCount; i++) if (!isDigit(c[i])) throw timeError(tlv, what, c);
  const pair = (i) => (c[i] - 0x30) * 10 + (c[i + 1] - 0x30);
  let y;
  let off;
  if (digitCount === 12) {
    const yy = pair(0);
    y = yy >= 50 ? 1900 + yy : 2000 + yy;
    off = 2;
  } else {
    y = pair(0) * 100 + pair(2);
    off = 4;
  }
  const mo = pair(off);
  const d = pair(off + 2);
  const h = pair(off + 4);
  const mi = pair(off + 6);
  const s = pair(off + 8);
  if (mo < 1 || mo > 12 || d < 1 || d > daysInMonth(y, mo) || h > 23 || mi > 59 || s > 59) {
    throw timeError(tlv, what, c);
  }
  let ms = Date.UTC(y, mo - 1, d, h, mi, s);
  if (y < 100) {
    // Date.UTC maps years 0..99 to 1900..1999; setUTCFullYear preserves 0000..0099.
    const dt = new Date(ms);
    dt.setUTCFullYear(y);
    ms = dt.getTime();
  }
  return ms;
}

/**
 * UTCTime (RFC 5280 s4.1.2.5.1): YYMMDDHHMMSSZ, pivot at 50.
 * @param {Uint8Array} bytes
 * @param {Tlv} tlv
 * @param {string} [what]
 * @returns {number} epoch ms UTC
 */
export function readUtcTime(bytes, tlv, what = 'UTCTime') {
  return readAsn1Time(bytes, tlv, TAG.UTC_TIME, 12, what);
}

/**
 * GeneralizedTime (RFC 5280 s4.1.2.5.2): YYYYMMDDHHMMSSZ, no fractional seconds.
 * @param {Uint8Array} bytes
 * @param {Tlv} tlv
 * @param {string} [what]
 * @returns {number} epoch ms UTC
 */
export function readGeneralizedTime(bytes, tlv, what = 'GeneralizedTime') {
  return readAsn1Time(bytes, tlv, TAG.GENERALIZED_TIME, 14, what);
}

/**
 * Either UTCTime or GeneralizedTime.
 * @param {Uint8Array} bytes
 * @param {Tlv} tlv
 * @param {string} [what]
 * @returns {number} epoch ms UTC
 */
export function readTime(bytes, tlv, what = 'Time') {
  if (tlv.tag === TAG.UTC_TIME) return readUtcTime(bytes, tlv, what);
  if (tlv.tag === TAG.GENERALIZED_TIME) return readGeneralizedTime(bytes, tlv, what);
  throw parseError(
    tlv.start,
    `expected UTCTime or GeneralizedTime for ${what}, got ${tagName(tlv.cls, tlv.tag)}`,
  );
}

const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

/**
 * Decode a primitive universal ASN.1 string, enforcing each type's alphabet.
 * @param {Uint8Array} bytes
 * @param {Tlv} tlv
 * @param {string} [what]
 * @returns {string}
 */
export function readString(bytes, tlv, what = 'string') {
  if (tlv.cls !== CLS.UNIVERSAL || tlv.constructed) {
    throw parseError(
      tlv.start,
      `expected primitive universal string for ${what}, got ${tagName(tlv.cls, tlv.tag)} ` +
        `(${tlv.constructed ? 'constructed' : 'primitive'})`,
    );
  }
  const c = content(bytes, tlv);
  const at = (i) => tlv.contentStart + i;
  switch (tlv.tag) {
    case TAG.UTF8_STRING: {
      try {
        return utf8Decoder.decode(c);
      } catch {
        throw parseError(tlv.start, `invalid UTF-8 in ${what}`);
      }
    }
    case TAG.PRINTABLE_STRING: {
      let s = '';
      for (let i = 0; i < c.byteLength; i++) {
        const b = c[i];
        const ok =
          (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a) || (b >= 0x30 && b <= 0x39) ||
          b === 0x20 || (b >= 0x27 && b <= 0x2f && b !== 0x2a) || b === 0x3a || b === 0x3d || b === 0x3f;
        if (!ok) {
          throw parseError(at(i), `byte 0x${b.toString(16)} outside PrintableString alphabet in ${what}`);
        }
        s += String.fromCharCode(b);
      }
      return s;
    }
    case TAG.IA5_STRING:
    case TAG.VISIBLE_STRING:
    case TAG.NUMERIC_STRING: {
      let s = '';
      for (let i = 0; i < c.byteLength; i++) {
        const b = c[i];
        if (b > 0x7f) throw parseError(at(i), `non-ASCII byte 0x${b.toString(16)} in ${what}`);
        if (tlv.tag === TAG.VISIBLE_STRING && (b < 0x20 || b > 0x7e)) {
          throw parseError(at(i), `byte 0x${b.toString(16)} outside VisibleString alphabet in ${what}`);
        }
        if (tlv.tag === TAG.NUMERIC_STRING && !(isDigit(b) || b === 0x20)) {
          throw parseError(at(i), `byte 0x${b.toString(16)} outside NumericString alphabet in ${what}`);
        }
        s += String.fromCharCode(b);
      }
      return s;
    }
    case TAG.TELETEX_STRING: {
      let s = '';
      for (let i = 0; i < c.byteLength; i++) s += String.fromCharCode(c[i]);
      return s;
    }
    case TAG.BMP_STRING: {
      if (c.byteLength % 2 !== 0) throw parseError(tlv.start, `odd-length BMPString in ${what}`);
      let s = '';
      for (let i = 0; i < c.byteLength; i += 2) {
        const unit = (c[i] << 8) | c[i + 1];
        if (unit >= 0xd800 && unit <= 0xdfff) {
          throw parseError(at(i), `surrogate code unit in BMPString ${what}`);
        }
        s += String.fromCharCode(unit);
      }
      return s;
    }
    default:
      throw parseError(tlv.start, `unsupported string type ${tagName(tlv.cls, tlv.tag)} for ${what}`);
  }
}

/**
 * Convert DER ECDSA-Sig-Value (`SEQUENCE { r, s }`) to fixed-width `r||s` for WebCrypto.
 * @param {Uint8Array} sig DER ECDSA-Sig-Value
 * @param {number} orderLen byte width of the curve order (32 / 48 / 66)
 * @param {(why: string) => Error} onInvalid error factory for the calling layer
 * @returns {Uint8Array}
 */
export function ecdsaDerToRaw(sig, orderLen, onInvalid) {
  let kids;
  try {
    kids = children(sig, readAllSequence(sig, 'ECDSA-Sig-Value'), 'ECDSA-Sig-Value');
  } catch (e) {
    throw onInvalid(e?.message ?? String(e));
  }
  if (kids.length !== 2) throw onInvalid(`expected { r, s }, got ${kids.length} fields`);

  let r;
  let s;
  try {
    r = readInteger(sig, kids[0], 'r');
    s = readInteger(sig, kids[1], 's');
  } catch (e) {
    throw onInvalid(e?.message ?? String(e));
  }
  const out = new Uint8Array(orderLen * 2);
  for (const [i, part] of [r, s].entries()) {
    const label = i === 0 ? 'r' : 's';
    if (part.negative) throw onInvalid(`${label} is negative`);
    let b = part.bytes;
    if (b.length > 1 && b[0] === 0x00) b = b.subarray(1);
    if (b.length > orderLen) throw onInvalid(`${label} is wider than the curve order`);
    out.set(b, orderLen * (i + 1) - b.length);
  }
  return out;
}
