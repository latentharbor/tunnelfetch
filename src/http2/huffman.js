// HPACK Huffman coding (RFC 7541 §5.2, Appendix B).

import { Http2Error, codes } from '../errors.js';

const HUFFMAN_CODE = [
  0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7,
  0xfffffe8, 0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec,
  0xfffffed, 0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3,
  0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb,
  0x14, 0x3f8, 0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa,
  0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
  0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
  0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb, 0x3fc,
  0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62,
  0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a,
  0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72,
  0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc, 0x22,
  0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26,
  0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2a, 0x7,
  0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78,
  0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd, 0x1ffd, 0xffffffc,
  0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9,
  0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf,
  0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
  0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef,
  0x3fffda, 0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde,
  0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec,
  0x1fffe0, 0x1fffe1, 0x3fffe0, 0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef,
  0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1,
  0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8, 0x1ffffec,
  0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1, 0x1ffffed,
  0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2,
  0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5,
  0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
  0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4,
  0x3ffffeb, 0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea,
  0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
  0x3fffffff,
];

const HUFFMAN_LEN = [
  13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
  28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
  6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
  5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
  13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
  7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
  15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
  6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
  20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
  24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
  22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
  21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
  26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
  19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
  20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
  26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
  30,
];

const EOS = 256;
const DFA_SYM = 0x100;
const DFA_EOS = 0x200;
const EMPTY = new Uint8Array(0);

// 4-bit nibble DFA over the 256 internal trie nodes. Shortest code is 5 bits, so one nibble
// emits at most one symbol. Entry layout: (sym << 16) | flags | nextState.
const { dfa, stateEnd, stateDepth } = buildDfa();

/** @private */
function buildDfa() {
  const left = new Int32Array(256);
  const right = new Int32Array(256);
  const depth = new Uint8Array(256);
  const allOnes = new Uint8Array(256);
  allOnes[0] = 1;
  let next = 1;

  for (let s = 0; s < HUFFMAN_CODE.length; s++) {
    const code = HUFFMAN_CODE[s];
    const len = HUFFMAN_LEN[s];
    let node = 0;
    for (let i = len - 1; i >= 1; i--) {
      const bit = (code >>> i) & 1;
      const arr = bit ? right : left;
      let child = arr[node];
      if (child === 0) {
        child = next++;
        arr[node] = child;
        depth[child] = depth[node] + 1;
        allOnes[child] = allOnes[node] & bit;
      }
      node = child;
    }
    const lastBit = code & 1;
    if (lastBit) right[node] = -(s + 1);
    else left[node] = -(s + 1);
  }

  // End-of-stream padding status: 0 = valid, 1 = >7 bits, 2 = non-one bit in padding.
  const endStatus = new Uint8Array(next);
  for (let st = 1; st < next; st++) {
    if (depth[st] > 7) endStatus[st] = 1;
    else if (!allOnes[st]) endStatus[st] = 2;
  }

  const table = new Int32Array(next * 16);
  for (let st = 0; st < next; st++) {
    const base = st << 4;
    for (let nib = 0; nib < 16; nib++) {
      let cur = st;
      let emitted = -1;
      let err = false;
      for (let b = 3; b >= 0; b--) {
        const child = (nib >>> b) & 1 ? right[cur] : left[cur];
        if (child < 0) {
          const sym = -(child + 1);
          if (sym === EOS) {
            err = true;
            break;
          }
          emitted = sym;
          cur = 0;
        } else {
          cur = child;
        }
      }
      table[base | nib] = err
        ? DFA_EOS
        : cur | (emitted >= 0 ? DFA_SYM | (emitted << 16) : 0);
    }
  }
  return { dfa: table, stateEnd: endStatus, stateDepth: depth };
}

/**
 * Exact byte length of `bytes` when Huffman-encoded.
 * @param {Uint8Array} bytes
 * @returns {number}
 */
export function huffmanEncodedLength(bytes) {
  let bits = 0;
  for (let i = 0; i < bytes.length; i++) bits += HUFFMAN_LEN[bytes[i]];
  return (bits + 7) >>> 3;
}

/**
 * Write Huffman-encoded `bytes` directly into `out` at `offset`, returning the new offset.
 * Uses pure 32-bit integer bit ops (no floating-point pow/floor).
 * @param {Uint8Array} bytes
 * @param {Uint8Array} out
 * @param {number} offset
 * @returns {number}
 */
export function huffmanEncodeInto(bytes, out, offset) {
  let o = offset;
  let acc = 0;
  let nbits = 0;
  for (let i = 0; i < bytes.length; i++) {
    const sym = bytes[i];
    const code = HUFFMAN_CODE[sym];
    const len = HUFFMAN_LEN[sym];
    if (len <= 24) {
      acc = (acc << len) | code;
      nbits += len;
      while (nbits >= 8) {
        nbits -= 8;
        out[o++] = (acc >>> nbits) & 0xff;
      }
      acc &= (1 << nbits) - 1;
    } else {
      // Split 25..30-bit codes into (len - 16) high bits and 16 low bits so nbits + part <= 31.
      const hiLen = len - 16;
      acc = (acc << hiLen) | (code >>> 16);
      nbits += hiLen;
      while (nbits >= 8) {
        nbits -= 8;
        out[o++] = (acc >>> nbits) & 0xff;
      }
      acc = ((acc & ((1 << nbits) - 1)) << 16) | (code & 0xffff);
      nbits += 16;
      while (nbits >= 8) {
        nbits -= 8;
        out[o++] = (acc >>> nbits) & 0xff;
      }
      acc &= (1 << nbits) - 1;
    }
  }
  if (nbits > 0) {
    const pad = 8 - nbits;
    out[o++] = ((acc << pad) | ((1 << pad) - 1)) & 0xff;
  }
  return o;
}

/**
 * Single-pass Huffman encoder using integer bit ops, padding the final byte with EOS (all ones).
 * @param {Uint8Array} bytes
 * @returns {Uint8Array}
 */
export function huffmanEncode(bytes) {
  const len = bytes.length;
  if (len === 0) return EMPTY;
  let out = new Uint8Array(Math.max(16, len + 4));
  let o = 0;
  let acc = 0;
  let nbits = 0;
  for (let i = 0; i < len; i++) {
    if (o + 4 > out.length) {
      const next = new Uint8Array(out.length * 2);
      next.set(out);
      out = next;
    }
    const sym = bytes[i];
    const code = HUFFMAN_CODE[sym];
    const clen = HUFFMAN_LEN[sym];
    if (clen <= 24) {
      acc = (acc << clen) | code;
      nbits += clen;
      while (nbits >= 8) {
        nbits -= 8;
        out[o++] = (acc >>> nbits) & 0xff;
      }
      acc &= (1 << nbits) - 1;
    } else {
      const hiLen = clen - 16;
      acc = (acc << hiLen) | (code >>> 16);
      nbits += hiLen;
      while (nbits >= 8) {
        nbits -= 8;
        out[o++] = (acc >>> nbits) & 0xff;
      }
      acc = ((acc & ((1 << nbits) - 1)) << 16) | (code & 0xffff);
      nbits += 16;
      while (nbits >= 8) {
        nbits -= 8;
        out[o++] = (acc >>> nbits) & 0xff;
      }
      acc &= (1 << nbits) - 1;
    }
  }
  if (nbits > 0) {
    if (o >= out.length) {
      const next = new Uint8Array(o + 1);
      next.set(out);
      out = next;
    }
    const pad = 8 - nbits;
    out[o++] = ((acc << pad) | ((1 << pad) - 1)) & 0xff;
  }
  return o === out.length ? out : out.subarray(0, o);
}

/**
 * Huffman-decode octets via 4-bit nibble DFA, failing closed on EOS and invalid padding.
 * @param {Uint8Array} bytes
 * @returns {Uint8Array}
 */
export function huffmanDecode(bytes) {
  const len = bytes.length;
  if (len === 0) return EMPTY;
  // Minimum code length is 5 bits, so floor(8 * len / 5) is a strict upper bound on output length.
  const out = new Uint8Array(((len * 8) / 5) | 0);
  let o = 0;
  let st = 0;
  for (let i = 0; i < len; i++) {
    const byte = bytes[i];
    let e = dfa[(st << 4) | (byte >>> 4)];
    if (e & DFA_EOS) {
      throw new Http2Error(
        codes.HTTP2_COMPRESSION,
        'Huffman string contains the EOS symbol, which RFC 7541 s5.2 forbids in a literal',
      );
    }
    if (e & DFA_SYM) out[o++] = e >>> 16;
    st = e & 0xff;

    e = dfa[(st << 4) | (byte & 0x0f)];
    if (e & DFA_EOS) {
      throw new Http2Error(
        codes.HTTP2_COMPRESSION,
        'Huffman string contains the EOS symbol, which RFC 7541 s5.2 forbids in a literal',
      );
    }
    if (e & DFA_SYM) out[o++] = e >>> 16;
    st = e & 0xff;
  }
  const end = stateEnd[st];
  if (end === 1) {
    throw new Http2Error(
      codes.HTTP2_COMPRESSION,
      `Huffman padding is ${stateDepth[st]} bits, over the 7-bit maximum RFC 7541 s5.2 allows`,
      { padBits: stateDepth[st] },
    );
  }
  if (end === 2) {
    throw new Http2Error(
      codes.HTTP2_COMPRESSION,
      'Huffman padding is not the most-significant bits of EOS (a non-one bit appears in it)',
    );
  }
  return o === out.length ? out : out.subarray(0, o);
}
