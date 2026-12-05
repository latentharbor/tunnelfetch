/**
 * @typedef {object} ChunkedOptions
 * @property {number} [maxBytes] total payload cap, default unlimited
 * @property {number} [maxChunkSize] per-chunk cap, default 64 MiB
 * @property {number} [maxTrailerBytes] trailer-section cap, default 8192
 * @property {import('../util/deadline.js').DeadlineController | null} [deadlines]
 */
/**
 * Decode a chunked body from `reader`, leaving bytes after the terminal CRLF untouched.
 * `trailers` resolves to `Headers` on clean completion, `null` on cancellation, or rejects on error.
 * @param {import('../util/bytes.js').ByteReader} reader
 * @param {ChunkedOptions} [opts]
 * @returns {{ stream: ReadableStream<Uint8Array>, trailers: Promise<Headers | null> }}
 */
export function decodeChunked(reader: import("../util/bytes.js").ByteReader, { maxBytes, maxChunkSize, maxTrailerBytes, deadlines }?: ChunkedOptions): {
    stream: ReadableStream<Uint8Array>;
    trailers: Promise<Headers | null>;
};
export type ChunkedOptions = {
    /**
     * total payload cap, default unlimited
     */
    maxBytes?: number | undefined;
    /**
     * per-chunk cap, default 64 MiB
     */
    maxChunkSize?: number | undefined;
    /**
     * trailer-section cap, default 8192
     */
    maxTrailerBytes?: number | undefined;
    deadlines?: import("../util/deadline.js").DeadlineController | null | undefined;
};
