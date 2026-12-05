// Shared byte-stream and binary helpers.
// Invariant: ByteReader parsers must be invariant to arbitrary chunk fragmentation.

import { TunnelFetchError, LimitError, codes } from '../errors.js';

const EMPTY = new Uint8Array(0);

/**
 * BYOB pull size: 16.5 KiB fits one full TLS 1.3 (16,406 B) or TLS 1.2 (16,413 B) record
 * in a single read so ByteReader._take() hits its zero-copy subarray fast path.
 */
const BYOB_PULL_BYTES = 16896;

/** Raised when the peer stops sending in the middle of a structure we must read whole. */
export class UnexpectedEofError extends TunnelFetchError {
  /**
   * @param {number} wanted bytes the structure needed (-1 when scanning for a delimiter)
   * @param {number} got bytes actually buffered when the stream ended
   * @param {string} what the structure being read, named in the message
   */
  constructor(wanted, got, what) {
    super('UNEXPECTED_EOF', `stream ended after ${got} of ${wanted} bytes while reading ${what}`, {
      wanted,
      got,
      what,
    });
  }
}

/**
 * @typedef {{ pull: () => Promise<Uint8Array | null>, cancel?: (reason?: unknown) => Promise<void> | void }} PullByteSource
 */

/**
 * Buffered reader over a ReadableStream<Uint8Array> or a direct async pull source.
 * Pulls with BYOB reads when the underlying source is a byte stream, falling back to default reads.
 */
export class ByteReader {
  /**
   * @param {ReadableStream<Uint8Array> | PullByteSource} readable
   * @param {number} [pullBytes]
   */
  constructor(readable, pullBytes = BYOB_PULL_BYTES) {
    /** @private */
    this._pullBytes =
      Number.isFinite(pullBytes) && pullBytes > 0 ? Math.floor(pullBytes) : BYOB_PULL_BYTES;
    /** @private @type {ReadableStreamBYOBReader | null} */
    this._byob = null;
    /** @private @type {(() => Promise<Uint8Array | null>) | null} */
    this._pullFn = null;
    /** @private @type {((reason?: unknown) => Promise<void> | void) | null} */
    this._cancelFn = null;
    /** @private @type {ReadableStreamDefaultReader<Uint8Array> | ReadableStreamBYOBReader | null} */
    this._reader = null;

    if (typeof (/** @type {PullByteSource} */ (readable)).pull === 'function') {
      const src = /** @type {PullByteSource} */ (readable);
      this._pullFn = src.pull;
      this._cancelFn = src.cancel ?? null;
    } else {
      const stream = /** @type {ReadableStream<Uint8Array>} */ (readable);
      try {
        this._byob = /** @type {any} */ (stream).getReader({ mode: 'byob' });
        this._reader = this._byob;
      } catch {
        this._reader = stream.getReader();
      }
    }
    /** @private @type {Uint8Array[]} */
    this._chunks = [];
    /** @private */
    this._qHead = 0;
    /** @private */
    this._head = 0;
    /** @private */
    this._len = 0;
    /** @private */
    this._eof = false;
    /** @private */
    this._done = false;
  }

  get buffered() {
    return this._len;
  }

  get atEof() {
    return this._eof && this._len === 0;
  }

  /**
   * Push bytes back to the front. Used when a layer over-reads.
   * @param {Uint8Array} bytes
   */
  unshift(bytes) {
    if (bytes.byteLength === 0) return;
    if (this._qHead < this._chunks.length && this._head > 0) {
      this._chunks[this._qHead] = this._chunks[this._qHead].subarray(this._head);
      this._head = 0;
    }
    if (this._qHead > 0) {
      this._chunks[--this._qHead] = bytes;
    } else {
      this._chunks.unshift(bytes);
    }
    this._len += bytes.byteLength;
  }

  /** @private */
  _advanceChunk() {
    this._chunks[this._qHead] = EMPTY;
    this._qHead++;
    this._head = 0;
    if (this._qHead === this._chunks.length) {
      this._chunks.length = 0;
      this._qHead = 0;
    } else if (this._qHead >= 16 && this._qHead * 2 >= this._chunks.length) {
      this._chunks = this._chunks.slice(this._qHead);
      this._qHead = 0;
    }
  }

  /**
   * Pull one non-empty chunk from the source. Returns false at EOF.
   * @private
   * @returns {Promise<boolean>}
   */
  async _pull() {
    while (!this._eof) {
      if (this._pullFn) {
        const value = await this._pullFn();
        if (value === null) {
          this._eof = true;
          return false;
        }
        if (value.byteLength > 0) {
          this._chunks.push(value);
          this._len += value.byteLength;
          return true;
        }
        continue;
      }
      const { value, done } = this._byob
        ? await this._byob.read(new Uint8Array(this._pullBytes))
        : await /** @type {ReadableStreamDefaultReader<Uint8Array>} */ (this._reader).read();
      if (done) {
        this._eof = true;
        return false;
      }
      if (value && value.byteLength > 0) {
        this._chunks.push(value);
        this._len += value.byteLength;
        return true;
      }
    }
    return false;
  }

  /**
   * Synchronously take `n` bytes if already buffered, else null (avoids async/Promise hops).
   * @param {number} n
   * @returns {Uint8Array | null}
   */
  tryTake(n) {
    if (n === 0) return EMPTY;
    return this._len >= n ? this._take(n) : null;
  }

  /**
   * Take exactly n bytes from the buffer. Caller guarantees _len >= n.
   * @private
   * @param {number} n
   * @returns {Uint8Array}
   */
  _take(n) {
    if (n === 0) return EMPTY;
    const first = this._chunks[this._qHead];
    const avail = first.byteLength - this._head;
    if (avail >= n) {
      const out = first.subarray(this._head, this._head + n);
      this._head += n;
      this._len -= n;
      if (this._head === first.byteLength) this._advanceChunk();
      return out;
    }
    const out = new Uint8Array(n);
    let o = 0;
    while (o < n) {
      const c = this._chunks[this._qHead];
      const from = this._head;
      const take = Math.min(c.byteLength - from, n - o);
      out.set(c.subarray(from, from + take), o);
      o += take;
      this._head += take;
      this._len -= take;
      if (this._head === c.byteLength) this._advanceChunk();
    }
    return out;
  }

  /**
   * Read exactly n bytes, or throw UnexpectedEofError.
   * @param {number} n
   * @param {string} [what]
   * @returns {Promise<Uint8Array>}
   */
  async readExactly(n, what = 'data') {
    if (n < 0 || !Number.isSafeInteger(n)) {
      throw new TunnelFetchError(codes.CONFIG_INVALID, `readExactly(${n}) is not a valid length`);
    }
    while (this._len < n) {
      if (!(await this._pull())) throw new UnexpectedEofError(n, this._len, what);
    }
    return this._take(n);
  }

  /**
   * Read at least 1 and at most n bytes. Returns null at clean EOF.
   * @param {number} [n]
   * @returns {Promise<Uint8Array | null>}
   */
  async readSome(n = 65536) {
    while (this._len === 0) {
      if (!(await this._pull())) return null;
    }
    return this._take(Math.min(n, this._len));
  }

  /**
   * Read until `needle` is found, returning everything up to and including it.
   * Scans in-place without compacting the remaining buffered tail.
   * @param {Uint8Array} needle
   * @param {number} maxBytes
   * @param {string} [what]
   * @returns {Promise<Uint8Array>}
   */
  async readUntil(needle, maxBytes, what = 'delimited data') {
    const nl = needle.byteLength;
    if (nl === 0) throw new TunnelFetchError(codes.CONFIG_INVALID, 'readUntil needs a needle');
    const b0 = needle[0];
    let scanned = 0;
    let scanChunk = this._qHead;
    let scanOff = this._head;

    for (;;) {
      const chunkCount = this._chunks.length - this._qHead;
      if (chunkCount > 0) {
        if (nl === 1) {
          // Zero-copy single-byte scan across all queued chunks without compaction.
          while (scanChunk < this._chunks.length) {
            const c = this._chunks[scanChunk];
            const found = c.indexOf(b0, scanOff);
            if (found >= 0) {
              const end = scanned + (found - scanOff) + 1;
              if (end > maxBytes) {
                throw new LimitError(
                  codes.LIMIT_HEADER,
                  `${what} is ${end} bytes, over the ${maxBytes} byte limit`,
                  { bytes: end, limit: maxBytes },
                );
              }
              return this._take(end);
            }
            scanned += c.byteLength - scanOff;
            scanChunk++;
            scanOff = 0;
          }
        } else if (chunkCount === 1) {
          // Single contiguous chunk: scan directly from _head without copying the remaining buffer.
          const c = this._chunks[this._qHead];
          const from = this._head + Math.max(0, scanned - nl + 1);
          const idx = indexOf(c, needle, from);
          if (idx >= 0) {
            const end = idx - this._head + nl;
            if (end > maxBytes) {
              throw new LimitError(
                codes.LIMIT_HEADER,
                `${what} is ${end} bytes, over the ${maxBytes} byte limit`,
                { bytes: end, limit: maxBytes },
              );
            }
            return this._take(end);
          }
          scanned = c.byteLength - this._head;
        } else {
          // Multi-byte needle across multiple chunks: scan chunk-by-chunk with boundary overlap.
          const fromLogical = Math.max(0, scanned - nl + 1);
          const hit = this._findMulti(needle, fromLogical);
          if (hit >= 0) {
            const end = hit + nl;
            if (end > maxBytes) {
              throw new LimitError(
                codes.LIMIT_HEADER,
                `${what} is ${end} bytes, over the ${maxBytes} byte limit`,
                { bytes: end, limit: maxBytes },
              );
            }
            return this._take(end);
          }
          scanned = this._len;
        }
      }

      if (scanned > maxBytes) {
        throw new LimitError(
          codes.LIMIT_HEADER,
          `${what} exceeded ${maxBytes} bytes with no delimiter found`,
          { bytes: scanned, limit: maxBytes },
        );
      }
      if (!(await this._pull())) throw new UnexpectedEofError(-1, scanned, what);
      if (nl === 1 && scanChunk < this._qHead) {
        scanChunk = this._qHead;
        scanOff = this._head;
      }
    }
  }

  /**
   * Locate a multi-byte needle starting at logical offset `fromLogical` across queued chunks
   * without compacting the queue.
   * @private
   * @param {Uint8Array} needle
   * @param {number} fromLogical
   * @returns {number}
   */
  _findMulti(needle, fromLogical) {
    const nl = needle.byteLength;
    const maxStart = this._len - nl;
    if (fromLogical > maxStart) return -1;
    const b0 = needle[0];

    let ci = this._qHead;
    let cOff = this._head;
    let logical = 0;

    // Advance to the chunk containing fromLogical.
    while (ci < this._chunks.length) {
      const avail = this._chunks[ci].byteLength - cOff;
      if (logical + avail > fromLogical) {
        cOff += fromLogical - logical;
        logical = fromLogical;
        break;
      }
      logical += avail;
      ci++;
      cOff = 0;
    }

    while (ci < this._chunks.length && logical <= maxStart) {
      const c = this._chunks[ci];
      const hit = c.indexOf(b0, cOff);
      if (hit < 0) {
        logical += c.byteLength - cOff;
        ci++;
        cOff = 0;
        continue;
      }
      logical += hit - cOff;
      if (logical > maxStart) return -1;
      // Verify remaining needle bytes starting at (ci, hit + 1).
      let match = true;
      let mCi = ci;
      let mOff = hit + 1;
      for (let j = 1; j < nl; j++) {
        while (mOff >= this._chunks[mCi].byteLength) {
          mCi++;
          mOff = 0;
        }
        if (this._chunks[mCi][mOff] !== needle[j]) {
          match = false;
          break;
        }
        mOff++;
      }
      if (match) return logical;
      cOff = hit + 1;
      logical++;
    }
    return -1;
  }

  /**
   * Drain everything remaining, up to maxBytes.
   * @param {number} [maxBytes]
   * @returns {Promise<Uint8Array>}
   */
  async readToEnd(maxBytes = Infinity) {
    const parts = [];
    let total = 0;
    for (;;) {
      const c = await this.readSome();
      if (c === null) break;
      total += c.byteLength;
      if (total > maxBytes) {
        throw new LimitError(codes.LIMIT_BODY, `body exceeded ${maxBytes} bytes`, {
          limit: maxBytes,
        });
      }
      parts.push(c);
    }
    return concat(parts, total);
  }

  releaseLock() {
    if (this._done) return;
    this._done = true;
    try {
      this._reader?.releaseLock();
    } catch {
      /* already released or errored */
    }
  }

  /** @param {unknown} [reason] */
  async cancel(reason) {
    if (this._done) return;
    this._done = true;
    try {
      if (this._cancelFn) await this._cancelFn(reason);
      else await this._reader?.cancel(reason);
    } catch {
      /* already errored */
    }
  }
}

/** Buffered writer over a WritableStream<Uint8Array>. */
export class ByteWriter {
  /** @param {WritableStream<Uint8Array>} writable */
  constructor(writable) {
    /** @private */
    this._writer = writable.getWriter();
    /** @private */
    this._done = false;
  }

  /**
   * @param {Uint8Array} bytes
   * @returns {Promise<void>}
   */
  write(bytes) {
    return this._writer.write(bytes);
  }

  /**
   * Write several buffers as one, avoiding per-piece stream overhead.
   * @param {Uint8Array[]} parts
   * @returns {Promise<void>}
   */
  writeAll(parts) {
    let total = 0;
    for (const p of parts) total += p.byteLength;
    return this._writer.write(concat(parts, total));
  }

  releaseLock() {
    if (this._done) return;
    this._done = true;
    try {
      this._writer.releaseLock();
    } catch {
      /* already released */
    }
  }

  async close() {
    if (this._done) return;
    this._done = true;
    try {
      await this._writer.close();
    } catch {
      /* peer may have closed first */
    }
  }

  /** @param {unknown} [reason] */
  async abort(reason) {
    if (this._done) return;
    this._done = true;
    try {
      await this._writer.abort(reason);
    } catch {
      /* already errored */
    }
  }
}

// ------------------------------------------------------------------ pure helpers

/**
 * @param {Uint8Array[]} parts
 * @param {number} [total]
 * @returns {Uint8Array}
 */
export function concat(parts, total) {
  if (total === undefined) {
    total = 0;
    for (const p of parts) total += p.byteLength;
  }
  if (parts.length === 1 && parts[0].byteLength === total) return parts[0];
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.byteLength;
  }
  return out;
}

/**
 * Find `needle` in `haystack` starting at `from`, delegating first-byte search to native memchr.
 * @param {Uint8Array} haystack
 * @param {Uint8Array} needle
 * @param {number} [from]
 * @returns {number}
 */
export function indexOf(haystack, needle, from = 0) {
  const n = needle.byteLength;
  if (n === 0) return Math.max(0, from);
  const start = Math.max(0, from);
  const first = needle[0];
  if (n === 1) return haystack.indexOf(first, start);
  const limit = haystack.byteLength - n;
  let i = start;
  while (i <= limit) {
    i = haystack.indexOf(first, i);
    if (i < 0 || i > limit) return -1;
    let j = 1;
    while (j < n && haystack[i + j] === needle[j]) j++;
    if (j === n) return i;
    i++;
  }
  return -1;
}

/**
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
export function equal(a, b) {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i++) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * Constant-time comparison (prefers runtime native timingSafeEqual when available).
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
export function timingSafeEqual(a, b) {
  if (a.byteLength !== b.byteLength) return false;
  if (NATIVE_TIMING_SAFE_EQUAL) return NATIVE_TIMING_SAFE_EQUAL(a, b);
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

const NATIVE_TIMING_SAFE_EQUAL = (() => {
  const fn = /** @type {any} */ (globalThis.crypto?.subtle)?.timingSafeEqual;
  if (typeof fn !== 'function') return null;
  try {
    const one = Uint8Array.of(1, 2, 3);
    const two = Uint8Array.of(1, 2, 4);
    if (fn.call(globalThis.crypto.subtle, one, one) !== true) return null;
    if (fn.call(globalThis.crypto.subtle, one, two) !== false) return null;
  } catch {
    return null;
  }
  return (/** @type {Uint8Array} */ a, /** @type {Uint8Array} */ b) =>
    fn.call(globalThis.crypto.subtle, a, b);
})();

const HEX = '0123456789abcdef';

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function toHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    const b = bytes[i];
    s += HEX[b >> 4] + HEX[b & 15];
  }
  return s;
}

const HEX_RE = /^[0-9a-fA-F]*$/;

/**
 * @param {string} hex whitespace and ':' separators tolerated
 * @returns {Uint8Array}
 */
export function fromHex(hex) {
  const clean = hex.replace(/[\s:]/g, '');
  if (clean.length % 2 || !HEX_RE.test(clean)) {
    throw new TunnelFetchError(codes.CONFIG_INVALID, 'odd-length or invalid hex string');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const NATIVE_FROM_BASE64 =
  typeof (/** @type {any} */ (Uint8Array)).fromBase64 === 'function'
    ? (/** @type {string} */ s) => /** @type {any} */ (Uint8Array).fromBase64(s)
    : null;

/**
 * Decode standard base64 into bytes.
 * @param {string} b64
 * @returns {Uint8Array}
 */
export function fromBase64(b64) {
  if (NATIVE_FROM_BASE64) return NATIVE_FROM_BASE64(b64);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const encoder = new TextEncoder();
/** @type {(s: string) => Uint8Array} */
export const utf8 = (s) => encoder.encode(s);

const LATIN1_CHUNK = 8192;

/**
 * Exact 1:1 octet-to-codepoint decode (unlike TextDecoder('latin1'), never remaps 0x80..0x9F).
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function latin1(bytes) {
  const len = bytes.byteLength;
  if (len === 0) return '';
  if (len <= LATIN1_CHUNK) return String.fromCharCode.apply(null, /** @type {any} */ (bytes));
  let s = '';
  for (let i = 0; i < len; i += LATIN1_CHUNK) {
    s += String.fromCharCode.apply(
      null,
      /** @type {any} */ (bytes.subarray(i, Math.min(i + LATIN1_CHUNK, len))),
    );
  }
  return s;
}

/**
 * Create an externally resolvable promise.
 * @template [T=void]
 * @returns {{ promise: Promise<T>, resolve: (value: T) => void, reject: (reason?: unknown) => void }}
 */
export function deferred() {
  /** @type {(value: T) => void} */
  let resolve;
  /** @type {(reason?: unknown) => void} */
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  // @ts-ignore assigned synchronously by executor
  return { promise, resolve, reject };
}

/**
 * Close a resource quietly, swallowing errors on teardown paths.
 * @param {{ close?: () => unknown } | null | undefined} target
 * @returns {Promise<void>}
 */
export async function quietClose(target) {
  if (!target || typeof target.close !== 'function') return;
  try {
    await target.close();
  } catch {
    /* already closed or broken */
  }
}

/** @param {number} n @returns {Uint8Array} */
export function u8(n) {
  return new Uint8Array([n & 0xff]);
}
/** @param {number} n @returns {Uint8Array} */
export function u16(n) {
  return new Uint8Array([(n >>> 8) & 0xff, n & 0xff]);
}
/** @param {number} n @returns {Uint8Array} */
export function u24(n) {
  return new Uint8Array([(n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}
/** @param {number} n @returns {Uint8Array} */
export function u32(n) {
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}
/** @type {(b: Uint8Array, o?: number) => number} */
export const readU16 = (b, o = 0) => (b[o] << 8) | b[o + 1];
/** @type {(b: Uint8Array, o?: number) => number} */
export const readU24 = (b, o = 0) => (b[o] << 16) | (b[o + 1] << 8) | b[o + 2];
/** @type {(b: Uint8Array, o?: number) => number} */
export const readU32 = (b, o = 0) =>
  ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
