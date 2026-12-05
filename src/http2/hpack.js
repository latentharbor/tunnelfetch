// HPACK (RFC 7541): header compression for HTTP/2.

import { Http2Error, LimitError, codes } from '../errors.js';
import { latin1, utf8 } from '../util/bytes.js';
import { huffmanDecode, huffmanEncodeInto, huffmanEncodedLength } from './huffman.js';

/** RFC 7541 Appendix A (1-based; index 0 is unused). */
const STATIC_TABLE = [
  ['', ''],
  [':authority', ''],
  [':method', 'GET'],
  [':method', 'POST'],
  [':path', '/'],
  [':path', '/index.html'],
  [':scheme', 'http'],
  [':scheme', 'https'],
  [':status', '200'],
  [':status', '204'],
  [':status', '206'],
  [':status', '304'],
  [':status', '400'],
  [':status', '404'],
  [':status', '500'],
  ['accept-charset', ''],
  ['accept-encoding', 'gzip, deflate'],
  ['accept-language', ''],
  ['accept-ranges', ''],
  ['accept', ''],
  ['access-control-allow-origin', ''],
  ['age', ''],
  ['allow', ''],
  ['authorization', ''],
  ['cache-control', ''],
  ['content-disposition', ''],
  ['content-encoding', ''],
  ['content-language', ''],
  ['content-length', ''],
  ['content-location', ''],
  ['content-range', ''],
  ['content-type', ''],
  ['cookie', ''],
  ['date', ''],
  ['etag', ''],
  ['expect', ''],
  ['expires', ''],
  ['from', ''],
  ['host', ''],
  ['if-match', ''],
  ['if-modified-since', ''],
  ['if-none-match', ''],
  ['if-range', ''],
  ['if-unmodified-since', ''],
  ['last-modified', ''],
  ['link', ''],
  ['location', ''],
  ['max-forwards', ''],
  ['proxy-authenticate', ''],
  ['proxy-authorization', ''],
  ['range', ''],
  ['referer', ''],
  ['refresh', ''],
  ['retry-after', ''],
  ['server', ''],
  ['set-cookie', ''],
  ['strict-transport-security', ''],
  ['transfer-encoding', ''],
  ['user-agent', ''],
  ['vary', ''],
  ['via', ''],
  ['www-authenticate', ''],
];
const STATIC_COUNT = STATIC_TABLE.length - 1; // 61

// O(1) lookup indices for the static table.
/** @type {Map<string, number>} */
const STATIC_FULL_INDEX = new Map();
/** @type {Map<string, number>} */
const STATIC_NAME_INDEX = new Map();
for (let i = 1; i <= STATIC_COUNT; i++) {
  const [name, value] = STATIC_TABLE[i];
  const key = `${name}\0${value}`;
  if (!STATIC_FULL_INDEX.has(key)) STATIC_FULL_INDEX.set(key, i);
  if (!STATIC_NAME_INDEX.has(name)) STATIC_NAME_INDEX.set(name, i);
}

const ENTRY_OVERHEAD = 32;
export const DEFAULT_HEADER_TABLE_SIZE = 4096;
const MAX_INTEGER_CONTINUATION_BYTES = 6;

// ---------------------------------------------------------------------- integer / string coding

/** @private */
function decodeInteger(buf, pos, n) {
  const max = (1 << n) - 1;
  if (pos >= buf.length) {
    throw new Http2Error(codes.HTTP2_COMPRESSION, 'truncated HPACK integer prefix');
  }
  let value = buf[pos++] & max;
  if (value < max) return { value, pos };
  let shift = 1;
  let bytes = 0;
  for (;;) {
    if (pos >= buf.length) {
      throw new Http2Error(codes.HTTP2_COMPRESSION, 'truncated HPACK integer continuation');
    }
    if (++bytes > MAX_INTEGER_CONTINUATION_BYTES) {
      throw new Http2Error(
        codes.HTTP2_COMPRESSION,
        `HPACK integer has more than ${MAX_INTEGER_CONTINUATION_BYTES} continuation bytes`,
      );
    }
    const b = buf[pos++];
    value += (b & 0x7f) * shift;
    if (!Number.isSafeInteger(value)) {
      throw new Http2Error(codes.HTTP2_COMPRESSION, 'HPACK integer overflows a safe integer');
    }
    if ((b & 0x80) === 0) break;
    shift *= 128;
  }
  return { value, pos };
}

/**
 * Decode an HPACK string literal directly to a 1:1 latin1 string (preserving opaque octets so
 * `str.length` always equals wire octet length per RFC 7541 §4.1).
 * @private
 */
function decodeString(buf, pos) {
  if (pos >= buf.length) {
    throw new Http2Error(codes.HTTP2_COMPRESSION, 'truncated HPACK string');
  }
  const huffman = (buf[pos] & 0x80) !== 0;
  const { value: len, pos: p } = decodeInteger(buf, pos, 7);
  if (p + len > buf.length) {
    throw new Http2Error(
      codes.HTTP2_COMPRESSION,
      `HPACK string length ${len} runs past the end of the header block`,
      { length: len, available: buf.length - p },
    );
  }
  const raw = buf.subarray(p, p + len);
  return { value: latin1(huffman ? huffmanDecode(raw) : raw), pos: p + len };
}

// ---------------------------------------------------------------------- decoder

/**
 * @typedef {object} HpackDecoderOptions
 * @property {number} [maxTableSize] advertised SETTINGS_HEADER_TABLE_SIZE, default 4096
 * @property {number} [maxHeaderListSize] decoded header list cap, default 262144
 */

/** Stateful HPACK decoder with an O(1) ring-buffer dynamic table. */
export class HpackDecoder {
  /** @param {HpackDecoderOptions} [opts] */
  constructor({ maxTableSize = DEFAULT_HEADER_TABLE_SIZE, maxHeaderListSize = 262144 } = {}) {
    /** @private @type {Array<[string, string, number] | undefined>} */
    this._ring = new Array(16);
    /** @private */
    this._head = 0;
    /** @private */
    this._count = 0;
    /** @private */
    this._size = 0;
    /** @private */
    this._maxSize = maxTableSize;
    /** @private */
    this._limit = maxTableSize;
    /** @private */
    this._maxHeaderListSize = maxHeaderListSize;
  }

  /** Current number of entries in the dynamic table. */
  get dynamicLength() {
    return this._count;
  }

  /** @private */
  _evictOldest() {
    const mask = this._ring.length - 1;
    const tail = (this._head + this._count - 1) & mask;
    const evicted = this._ring[tail];
    this._ring[tail] = undefined;
    this._count--;
    this._size -= evicted[2];
  }

  /** @private */
  _lookup(i) {
    if (i === 0) {
      throw new Http2Error(codes.HTTP2_COMPRESSION, 'HPACK index 0 is not a valid table entry');
    }
    if (i <= STATIC_COUNT) return STATIC_TABLE[i];
    const d = i - STATIC_COUNT - 1;
    if (d >= this._count) {
      throw new Http2Error(
        codes.HTTP2_COMPRESSION,
        `HPACK index ${i} is out of range (static 1..${STATIC_COUNT}, dynamic holds ${this._count})`,
        { index: i, staticCount: STATIC_COUNT, dynamicLength: this._count },
      );
    }
    return this._ring[(this._head + d) & (this._ring.length - 1)];
  }

  /** @private */
  _insert(name, value) {
    const entrySize = name.length + value.length + ENTRY_OVERHEAD;
    while (this._size + entrySize > this._maxSize && this._count > 0) {
      this._evictOldest();
    }
    if (entrySize <= this._maxSize) {
      if (this._count === this._ring.length) {
        const oldCap = this._ring.length;
        const next = new Array(oldCap * 2);
        const mask = oldCap - 1;
        for (let i = 0; i < this._count; i++) next[i] = this._ring[(this._head + i) & mask];
        this._ring = next;
        this._head = 0;
      }
      this._head = (this._head - 1) & (this._ring.length - 1);
      this._ring[this._head] = [name, value, entrySize];
      this._count++;
      this._size += entrySize;
    }
  }

  /** @private */
  _resize(newSize) {
    if (newSize > this._limit) {
      throw new Http2Error(
        codes.HTTP2_COMPRESSION,
        `dynamic table size update to ${newSize} exceeds the advertised limit ${this._limit}`,
        { requested: newSize, limit: this._limit },
      );
    }
    this._maxSize = newSize;
    while (this._size > this._maxSize && this._count > 0) {
      this._evictOldest();
    }
  }

  /**
   * Decode one HPACK header block into an ordered list of [name, value] pairs.
   * @param {Uint8Array} block
   * @returns {Array<[string, string]>}
   */
  decode(block) {
    /** @type {Array<[string, string]>} */
    const out = [];
    let listSize = 0;
    let pos = 0;
    let sawField = false;

    const add = (name, value) => {
      listSize += name.length + value.length + ENTRY_OVERHEAD;
      if (listSize > this._maxHeaderListSize) {
        throw new LimitError(
          codes.HTTP2_HEADER,
          `decoded header list reached ${listSize} bytes, over the ${this._maxHeaderListSize} byte limit`,
          { limit: this._maxHeaderListSize },
        );
      }
      out.push([name, value]);
    };

    while (pos < block.length) {
      const first = block[pos];
      if (first & 0x80) {
        const { value: idx, pos: p } = decodeInteger(block, pos, 7);
        pos = p;
        const entry = this._lookup(idx);
        add(entry[0], entry[1]);
        sawField = true;
      } else if (first & 0x40) {
        pos = this._literal(block, pos, 6, add, true);
        sawField = true;
      } else if (first & 0x20) {
        if (sawField) {
          throw new Http2Error(
            codes.HTTP2_COMPRESSION,
            'dynamic table size update must precede every header field in the block (RFC 7541 s4.2)',
          );
        }
        const { value: newSize, pos: p } = decodeInteger(block, pos, 5);
        pos = p;
        this._resize(newSize);
      } else {
        pos = this._literal(block, pos, 4, add, false);
        sawField = true;
      }
    }
    return out;
  }

  /** @private */
  _literal(block, pos, prefixBits, add, shouldIndex) {
    const { value: nameIdx, pos: p1 } = decodeInteger(block, pos, prefixBits);
    let name;
    let p = p1;
    if (nameIdx === 0) {
      const s = decodeString(block, p);
      name = s.value;
      p = s.pos;
    } else {
      name = this._lookup(nameIdx)[0];
    }
    const vs = decodeString(block, p);
    add(name, vs.value);
    if (shouldIndex) this._insert(name, vs.value);
    return vs.pos;
  }
}

// ---------------------------------------------------------------------- encoder

/**
 * @typedef {object} HpackField
 * @property {string} name lowercased field name
 * @property {string} value field value
 * @property {'incremental' | 'without' | 'never'} [indexing] default 'incremental'
 */

/** @private */
function ensureCapacity(buf, pos, need) {
  if (pos + need <= buf.length) return buf;
  let cap = buf.length * 2;
  while (cap < pos + need) cap *= 2;
  const next = new Uint8Array(cap);
  next.set(buf.subarray(0, pos));
  return next;
}

/** @private */
function writeInteger(buf, pos, value, n, prefixBits) {
  const max = (1 << n) - 1;
  if (value < max) {
    buf[pos] = prefixBits | value;
    return pos + 1;
  }
  buf[pos++] = prefixBits | max;
  let v = value - max;
  while (v >= 0x80) {
    buf[pos++] = (v & 0x7f) | 0x80;
    v = Math.floor(v / 128);
  }
  buf[pos++] = v;
  return pos;
}

/**
 * Encode an ordered list of header fields into one HPACK block using a single growable buffer.
 * Optionally emits RFC 7541 §6.3 Dynamic Table Size Updates at the start of the block.
 * @param {HpackField[]} fields
 * @param {{ tableSizeUpdates?: number[] }} [opts]
 * @returns {Uint8Array}
 */
export function encodeHeaderBlock(fields, opts) {
  let buf = new Uint8Array(256);
  let pos = 0;

  if (opts?.tableSizeUpdates) {
    for (const size of opts.tableSizeUpdates) {
      buf = ensureCapacity(buf, pos, 10);
      pos = writeInteger(buf, pos, size, 5, 0x20);
    }
  }

  for (let i = 0; i < fields.length; i++) {
    const f = fields[i];
    const name = f.name;
    const fullIdx = STATIC_FULL_INDEX.get(`${name}\0${f.value}`);
    if (fullIdx !== undefined) {
      buf = ensureCapacity(buf, pos, 4);
      pos = writeInteger(buf, pos, fullIdx, 7, 0x80);
      continue;
    }

    const indexing = f.indexing ?? 'incremental';
    const prefixBits = indexing === 'incremental' ? 0x40 : indexing === 'never' ? 0x10 : 0x00;
    const prefixWidth = indexing === 'incremental' ? 6 : 4;
    const nameIdx = STATIC_NAME_INDEX.get(name) ?? 0;

    if (nameIdx) {
      buf = ensureCapacity(buf, pos, 4);
      pos = writeInteger(buf, pos, nameIdx, prefixWidth, prefixBits);
    } else {
      const nameBytes = utf8(name);
      const hLen = huffmanEncodedLength(nameBytes);
      const useHuff = hLen < nameBytes.length;
      const wireLen = useHuff ? hLen : nameBytes.length;
      buf = ensureCapacity(buf, pos, 12 + wireLen);
      pos = writeInteger(buf, pos, 0, prefixWidth, prefixBits);
      pos = writeInteger(buf, pos, wireLen, 7, useHuff ? 0x80 : 0x00);
      if (useHuff) {
        pos = huffmanEncodeInto(nameBytes, buf, pos);
      } else {
        buf.set(nameBytes, pos);
        pos += wireLen;
      }
    }

    const valueBytes = utf8(f.value);
    const vHLen = huffmanEncodedLength(valueBytes);
    const vUseHuff = vHLen < valueBytes.length;
    const vWireLen = vUseHuff ? vHLen : valueBytes.length;
    buf = ensureCapacity(buf, pos, 10 + vWireLen);
    pos = writeInteger(buf, pos, vWireLen, 7, vUseHuff ? 0x80 : 0x00);
    if (vUseHuff) {
      pos = huffmanEncodeInto(valueBytes, buf, pos);
    } else {
      buf.set(valueBytes, pos);
      pos += vWireLen;
    }
  }

  return pos === buf.length ? buf : buf.subarray(0, pos);
}

export { STATIC_TABLE, STATIC_COUNT };
