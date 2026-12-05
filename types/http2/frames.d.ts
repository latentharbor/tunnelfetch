/**
 * @typedef {object} Frame
 * @property {number} type
 * @property {number} flags
 * @property {number} streamId
 * @property {Uint8Array} payload
 */
/**
 * Read one HTTP/2 frame, enforcing `maxFrameSize` before reading the payload.
 * Returns null only on a clean EOF at a frame boundary.
 * @param {import('../util/bytes.js').ByteReader} reader
 * @param {number} [maxFrameSize]
 * @returns {Promise<Frame | null>}
 */
export function readFrame(reader: import("../util/bytes.js").ByteReader, maxFrameSize?: number): Promise<Frame | null>;
/**
 * Serialise one frame (header + payload) into a single buffer.
 * @param {number} type
 * @param {number} flags
 * @param {number} streamId
 * @param {Uint8Array} [payload]
 * @returns {Uint8Array}
 */
export function serializeFrame(type: number, flags: number, streamId: number, payload?: Uint8Array): Uint8Array;
/**
 * Serialise a SETTINGS frame preserving entry order, or an empty SETTINGS ACK.
 * @param {Array<[number, number]>} entries
 * @param {boolean} [ack]
 * @returns {Uint8Array}
 */
export function settingsFrame(entries: Array<[number, number]>, ack?: boolean): Uint8Array;
/**
 * Serialise a WINDOW_UPDATE frame (RFC 9113 §6.9).
 * @param {number} streamId
 * @param {number} increment
 * @returns {Uint8Array}
 */
export function windowUpdateFrame(streamId: number, increment: number): Uint8Array;
/**
 * Serialise a RST_STREAM frame (RFC 9113 §6.4).
 * @param {number} streamId
 * @param {number} errorCode
 * @returns {Uint8Array}
 */
export function rstStreamFrame(streamId: number, errorCode: number): Uint8Array;
/**
 * Serialise a PING frame (RFC 9113 §6.7).
 * @param {Uint8Array} opaque
 * @param {boolean} [ack]
 * @returns {Uint8Array}
 */
export function pingFrame(opaque: Uint8Array, ack?: boolean): Uint8Array;
/**
 * Serialise a GOAWAY frame (RFC 9113 §6.8).
 * @param {number} lastStreamId
 * @param {number} errorCode
 * @param {Uint8Array} [debug]
 * @returns {Uint8Array}
 */
export function goawayFrame(lastStreamId: number, errorCode: number, debug?: Uint8Array): Uint8Array;
/**
 * Serialise a HEADERS frame with optional PRIORITY fields in a single allocation.
 * @param {number} streamId
 * @param {Uint8Array} block
 * @param {{ endStream?: boolean, endHeaders?: boolean,
 *   priority?: { exclusive?: boolean, streamDependency?: number, weight: number } | null }} [opts]
 * @returns {Uint8Array}
 */
export function headersFrame(streamId: number, block: Uint8Array, { endStream, endHeaders, priority }?: {
    endStream?: boolean;
    endHeaders?: boolean;
    priority?: {
        exclusive?: boolean;
        streamDependency?: number;
        weight: number;
    } | null;
}): Uint8Array;
/**
 * Serialise a CONTINUATION frame (RFC 9113 §6.10).
 * @param {number} streamId
 * @param {Uint8Array} block
 * @param {boolean} endHeaders
 * @returns {Uint8Array}
 */
export function continuationFrame(streamId: number, block: Uint8Array, endHeaders: boolean): Uint8Array;
/**
 * Serialise a DATA frame (RFC 9113 §6.1).
 * @param {number} streamId
 * @param {Uint8Array} data
 * @param {boolean} endStream
 * @returns {Uint8Array}
 */
export function dataFrame(streamId: number, data: Uint8Array, endStream: boolean): Uint8Array;
/**
 * Strip padding from a PADDED DATA/HEADERS payload.
 * @param {Uint8Array} payload
 * @returns {{ data: Uint8Array, padLength: number }}
 */
export function stripPadding(payload: Uint8Array): {
    data: Uint8Array;
    padLength: number;
};
/**
 * Extract the header block fragment from a HEADERS payload, stripping PADDED and PRIORITY fields.
 * @param {Uint8Array} payload
 * @param {number} flags
 * @returns {Uint8Array}
 */
export function headersBlockFragment(payload: Uint8Array, flags: number): Uint8Array;
/**
 * Parse a SETTINGS payload into [id, value] pairs.
 * @param {Uint8Array} payload
 * @returns {Array<[number, number]>}
 */
export function parseSettings(payload: Uint8Array): Array<[number, number]>;
/**
 * Parse a 4-byte WINDOW_UPDATE payload into its 31-bit increment.
 * @param {Uint8Array} payload
 * @returns {number}
 */
export function parseWindowUpdate(payload: Uint8Array): number;
/**
 * Parse a 4-byte RST_STREAM payload into its 32-bit error code.
 * @param {Uint8Array} payload
 * @returns {number}
 */
export function parseRstStream(payload: Uint8Array): number;
/**
 * Parse a GOAWAY payload (RFC 9113 §6.8).
 * @param {Uint8Array} payload
 * @returns {{ lastStreamId: number, errorCode: number, debug: Uint8Array }}
 */
export function parseGoaway(payload: Uint8Array): {
    lastStreamId: number;
    errorCode: number;
    debug: Uint8Array;
};
export const FRAME_HEADER_SIZE: 9;
export type Frame = {
    type: number;
    flags: number;
    streamId: number;
    payload: Uint8Array;
};
