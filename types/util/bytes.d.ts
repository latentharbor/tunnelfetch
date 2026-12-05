/**
 * @param {Uint8Array[]} parts
 * @param {number} [total]
 * @returns {Uint8Array}
 */
export function concat(parts: Uint8Array[], total?: number): Uint8Array;
/**
 * Find `needle` in `haystack` starting at `from`, delegating first-byte search to native memchr.
 * @param {Uint8Array} haystack
 * @param {Uint8Array} needle
 * @param {number} [from]
 * @returns {number}
 */
export function indexOf(haystack: Uint8Array, needle: Uint8Array, from?: number): number;
/**
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
export function equal(a: Uint8Array, b: Uint8Array): boolean;
/**
 * Constant-time comparison (prefers runtime native timingSafeEqual when available).
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean;
/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function toHex(bytes: Uint8Array): string;
/**
 * @param {string} hex whitespace and ':' separators tolerated
 * @returns {Uint8Array}
 */
export function fromHex(hex: string): Uint8Array;
/**
 * Decode standard base64 into bytes.
 * @param {string} b64
 * @returns {Uint8Array}
 */
export function fromBase64(b64: string): Uint8Array;
/**
 * Exact 1:1 octet-to-codepoint decode (unlike TextDecoder('latin1'), never remaps 0x80..0x9F).
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function latin1(bytes: Uint8Array): string;
/**
 * Create an externally resolvable promise.
 * @template [T=void]
 * @returns {{ promise: Promise<T>, resolve: (value: T) => void, reject: (reason?: unknown) => void }}
 */
export function deferred<T = void>(): {
    promise: Promise<T>;
    resolve: (value: T) => void;
    reject: (reason?: unknown) => void;
};
/**
 * Close a resource quietly, swallowing errors on teardown paths.
 * @param {{ close?: () => unknown } | null | undefined} target
 * @returns {Promise<void>}
 */
export function quietClose(target: {
    close?: () => unknown;
} | null | undefined): Promise<void>;
/** @param {number} n @returns {Uint8Array} */
export function u8(n: number): Uint8Array;
/** @param {number} n @returns {Uint8Array} */
export function u16(n: number): Uint8Array;
/** @param {number} n @returns {Uint8Array} */
export function u24(n: number): Uint8Array;
/** @param {number} n @returns {Uint8Array} */
export function u32(n: number): Uint8Array;
/** Raised when the peer stops sending in the middle of a structure we must read whole. */
export class UnexpectedEofError extends TunnelFetchError {
    /**
     * @param {number} wanted bytes the structure needed (-1 when scanning for a delimiter)
     * @param {number} got bytes actually buffered when the stream ended
     * @param {string} what the structure being read, named in the message
     */
    constructor(wanted: number, got: number, what: string);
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
    constructor(readable: ReadableStream<Uint8Array> | PullByteSource, pullBytes?: number);
    /** @private */
    private _pullBytes;
    /** @private @type {ReadableStreamBYOBReader | null} */
    private _byob;
    /** @private @type {(() => Promise<Uint8Array | null>) | null} */
    private _pullFn;
    /** @private @type {((reason?: unknown) => Promise<void> | void) | null} */
    private _cancelFn;
    /** @private @type {ReadableStreamDefaultReader<Uint8Array> | ReadableStreamBYOBReader | null} */
    private _reader;
    /** @private @type {Uint8Array[]} */
    private _chunks;
    /** @private */
    private _qHead;
    /** @private */
    private _head;
    /** @private */
    private _len;
    /** @private */
    private _eof;
    /** @private */
    private _done;
    get buffered(): number;
    get atEof(): boolean;
    /**
     * Push bytes back to the front. Used when a layer over-reads.
     * @param {Uint8Array} bytes
     */
    unshift(bytes: Uint8Array): void;
    /** @private */
    private _advanceChunk;
    /**
     * Pull one non-empty chunk from the source. Returns false at EOF.
     * @private
     * @returns {Promise<boolean>}
     */
    private _pull;
    /**
     * Synchronously take `n` bytes if already buffered, else null (avoids async/Promise hops).
     * @param {number} n
     * @returns {Uint8Array | null}
     */
    tryTake(n: number): Uint8Array | null;
    /**
     * Take exactly n bytes from the buffer. Caller guarantees _len >= n.
     * @private
     * @param {number} n
     * @returns {Uint8Array}
     */
    private _take;
    /**
     * Read exactly n bytes, or throw UnexpectedEofError.
     * @param {number} n
     * @param {string} [what]
     * @returns {Promise<Uint8Array>}
     */
    readExactly(n: number, what?: string): Promise<Uint8Array>;
    /**
     * Read at least 1 and at most n bytes. Returns null at clean EOF.
     * @param {number} [n]
     * @returns {Promise<Uint8Array | null>}
     */
    readSome(n?: number): Promise<Uint8Array | null>;
    /**
     * Read until `needle` is found, returning everything up to and including it.
     * Scans in-place without compacting the remaining buffered tail.
     * @param {Uint8Array} needle
     * @param {number} maxBytes
     * @param {string} [what]
     * @returns {Promise<Uint8Array>}
     */
    readUntil(needle: Uint8Array, maxBytes: number, what?: string): Promise<Uint8Array>;
    /**
     * Locate a multi-byte needle starting at logical offset `fromLogical` across queued chunks
     * without compacting the queue.
     * @private
     * @param {Uint8Array} needle
     * @param {number} fromLogical
     * @returns {number}
     */
    private _findMulti;
    /**
     * Drain everything remaining, up to maxBytes.
     * @param {number} [maxBytes]
     * @returns {Promise<Uint8Array>}
     */
    readToEnd(maxBytes?: number): Promise<Uint8Array>;
    releaseLock(): void;
    /** @param {unknown} [reason] */
    cancel(reason?: unknown): Promise<void>;
}
/** Buffered writer over a WritableStream<Uint8Array>. */
export class ByteWriter {
    /** @param {WritableStream<Uint8Array>} writable */
    constructor(writable: WritableStream<Uint8Array>);
    /** @private */
    private _writer;
    /** @private */
    private _done;
    /**
     * @param {Uint8Array} bytes
     * @returns {Promise<void>}
     */
    write(bytes: Uint8Array): Promise<void>;
    /**
     * Write several buffers as one, avoiding per-piece stream overhead.
     * @param {Uint8Array[]} parts
     * @returns {Promise<void>}
     */
    writeAll(parts: Uint8Array[]): Promise<void>;
    releaseLock(): void;
    close(): Promise<void>;
    /** @param {unknown} [reason] */
    abort(reason?: unknown): Promise<void>;
}
/** @type {(s: string) => Uint8Array} */
export const utf8: (s: string) => Uint8Array;
/** @type {(b: Uint8Array, o?: number) => number} */
export const readU16: (b: Uint8Array, o?: number) => number;
/** @type {(b: Uint8Array, o?: number) => number} */
export const readU24: (b: Uint8Array, o?: number) => number;
/** @type {(b: Uint8Array, o?: number) => number} */
export const readU32: (b: Uint8Array, o?: number) => number;
export type PullByteSource = {
    pull: () => Promise<Uint8Array | null>;
    cancel?: (reason?: unknown) => Promise<void> | void;
};
import { TunnelFetchError } from '../errors.js';
