/**
 * Compute Accept-Encoding for the caller's registered decoders, validating each entry and
 * deduplicating case variants while preserving registration order.
 *
 * @param {Record<string, BodyDecoder> | null | undefined} decoders
 * @returns {string}
 */
export function acceptEncodingFor(decoders: Record<string, BodyDecoder> | null | undefined): string;
/**
 * Undo a response's Content-Encoding stack in reverse order, enforcing `maxBytes` per stage.
 *
 * @param {ReadableStream<Uint8Array>} stream
 * @param {string | null | undefined} contentEncoding
 * @param {Record<string, BodyDecoder> | null} [decoders]
 * @param {number} [maxBytes]
 * @param {number | null} [declaredWireLength]
 * @returns {ReadableStream<Uint8Array>}
 */
export function decodeBody(stream: ReadableStream<Uint8Array>, contentEncoding: string | null | undefined, decoders?: Record<string, BodyDecoder> | null, maxBytes?: number, declaredWireLength?: number | null): ReadableStream<Uint8Array>;
/**
 * Extract the charset parameter from a Content-Type header value.
 * @param {string | null | undefined} contentType
 * @returns {string | null}
 */
export function charsetFromContentType(contentType: string | null | undefined): string | null;
/**
 * Determine response body charset: BOM > Content-Type > HTML `<meta>` prescan > utf-8.
 * @param {string | null | undefined} contentType
 * @param {Uint8Array} [bodyPrefix]
 * @returns {string}
 */
export function charsetFor(contentType: string | null | undefined, bodyPrefix?: Uint8Array): string;
/**
 * Decode bytes with a WHATWG encoding label, throwing HttpError(HTTP_CHARSET) on unknown labels.
 * @param {Uint8Array} bytes
 * @param {string} [charset]
 * @returns {string}
 */
export function decodeText(bytes: Uint8Array, charset?: string): string;
/** Default Accept-Encoding matching what DecompressionStream supports natively. */
export const ACCEPT_ENCODING: "gzip, deflate";
/**
 * Caller-supplied streaming content decoder: coded bytes in, decoded bytes out.
 */
export type BodyDecoder = (stream: ReadableStream<Uint8Array>) => ReadableStream<Uint8Array>;
