/**
 * @typedef {object} InformationalHead
 * @property {'1.0' | '1.1'} httpVersion
 * @property {number} status
 * @property {string} statusText
 * @property {Headers} headers
 */
/**
 * @typedef {object} ResponseHead
 * @property {'1.0' | '1.1'} httpVersion
 * @property {number} status
 * @property {string} statusText
 * @property {Headers} headers
 * @property {string[]} setCookie unfolded Set-Cookie header values
 * @property {InformationalHead[]} informational skipped 1xx heads before the final response
 */
/**
 * @typedef {object} ReadHeadOptions
 * @property {number} [maxHeaderBytes] total budget across all heads (including 1xx), default 65536
 */
/**
 * Read the response head, skipping and collecting any preceding 1xx responses (refusing 101).
 * @param {import('../util/bytes.js').ByteReader} reader
 * @param {ReadHeadOptions} [opts]
 * @returns {Promise<ResponseHead>}
 */
export function readResponseHead(reader: import("../util/bytes.js").ByteReader, { maxHeaderBytes }?: ReadHeadOptions): Promise<ResponseHead>;
/** @typedef {'none' | 'content-length' | 'chunked' | 'until-close'} FramingKind */
/**
 * @typedef {object} Framing
 * @property {FramingKind} kind
 * @property {number} [length] declared byte count (content-length framing only)
 * @property {boolean} keepAliveEligible whether the socket may be reused after the body ends
 */
/**
 * Determine response body framing per RFC 9112 §6.3, failing closed on any smuggling ambiguity.
 * @param {{ status: number, method?: string, headers: Headers }} res
 * @returns {Framing}
 */
export function bodyFraming({ status, method, headers }: {
    status: number;
    method?: string;
    headers: Headers;
}): Framing;
/**
 * @typedef {ReadableStream<Uint8Array> & { completed: Promise<boolean>,
 *   trailers: Promise<Headers | null> }} BodyStream
 */
/**
 * @typedef {object} ReadBodyOptions
 * @property {number} [maxBytes] fail-closed cap on total payload bytes, default unlimited
 * @property {import('../util/deadline.js').DeadlineController | null} [deadlines]
 */
/**
 * Stream the response body according to `framing`, exposing `completed` and `trailers`.
 * @param {import('../util/bytes.js').ByteReader} reader
 * @param {Framing} framing
 * @param {ReadBodyOptions} [opts]
 * @returns {BodyStream}
 */
export function readResponseBody(reader: import("../util/bytes.js").ByteReader, framing: Framing, { maxBytes, deadlines }?: ReadBodyOptions): BodyStream;
export type InformationalHead = {
    httpVersion: "1.0" | "1.1";
    status: number;
    statusText: string;
    headers: Headers;
};
export type ResponseHead = {
    httpVersion: "1.0" | "1.1";
    status: number;
    statusText: string;
    headers: Headers;
    /**
     * unfolded Set-Cookie header values
     */
    setCookie: string[];
    /**
     * skipped 1xx heads before the final response
     */
    informational: InformationalHead[];
};
export type ReadHeadOptions = {
    /**
     * total budget across all heads (including 1xx), default 65536
     */
    maxHeaderBytes?: number | undefined;
};
export type FramingKind = "none" | "content-length" | "chunked" | "until-close";
export type Framing = {
    kind: FramingKind;
    /**
     * declared byte count (content-length framing only)
     */
    length?: number | undefined;
    /**
     * whether the socket may be reused after the body ends
     */
    keepAliveEligible: boolean;
};
export type BodyStream = ReadableStream<Uint8Array> & {
    completed: Promise<boolean>;
    trailers: Promise<Headers | null>;
};
export type ReadBodyOptions = {
    /**
     * fail-closed cap on total payload bytes, default unlimited
     */
    maxBytes?: number | undefined;
    deadlines?: import("../util/deadline.js").DeadlineController | null | undefined;
};
