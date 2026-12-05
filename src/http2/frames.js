// HTTP/2 frame layer (RFC 9113 §4, §6): single-allocation serialisers and payload parsers.

import { Http2Error, codes } from '../errors.js';
import { UnexpectedEofError, readU16, readU32 } from '../util/bytes.js';
import { FRAME, FLAG, DEFAULT_MAX_FRAME_SIZE } from './constants.js';

export const FRAME_HEADER_SIZE = 9;
const EMPTY = new Uint8Array(0);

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
export async function readFrame(reader, maxFrameSize = DEFAULT_MAX_FRAME_SIZE) {
  let header = reader.tryTake(FRAME_HEADER_SIZE);
  if (header === null) {
    try {
      header = await reader.readExactly(FRAME_HEADER_SIZE, 'HTTP/2 frame header');
    } catch (e) {
      if (e instanceof UnexpectedEofError && e.detail?.got === 0) return null;
      throw e;
    }
  }
  const length = (header[0] << 16) | (header[1] << 8) | header[2];
  const type = header[3];
  const flags = header[4];
  const streamId = readU32(header, 5) & 0x7fffffff;
  if (length > maxFrameSize) {
    throw new Http2Error(
      codes.HTTP2_FRAME_SIZE,
      `frame length ${length} exceeds SETTINGS_MAX_FRAME_SIZE ${maxFrameSize}`,
      { length, limit: maxFrameSize, type, streamId },
    );
  }
  const payload =
    length === 0
      ? EMPTY
      : (reader.tryTake(length) ?? (await reader.readExactly(length, 'HTTP/2 frame payload')));
  return { type, flags, streamId, payload };
}

// ---------------------------------------------------------------------- serialisers

/** Allocate a frame buffer and write the 9-octet header in one step. @private */
function allocFrame(type, flags, streamId, payloadLen) {
  const out = new Uint8Array(FRAME_HEADER_SIZE + payloadLen);
  out[0] = (payloadLen >>> 16) & 0xff;
  out[1] = (payloadLen >>> 8) & 0xff;
  out[2] = payloadLen & 0xff;
  out[3] = type;
  out[4] = flags;
  out[5] = (streamId >>> 24) & 0x7f;
  out[6] = (streamId >>> 16) & 0xff;
  out[7] = (streamId >>> 8) & 0xff;
  out[8] = streamId & 0xff;
  return out;
}

/**
 * Serialise one frame (header + payload) into a single buffer.
 * @param {number} type
 * @param {number} flags
 * @param {number} streamId
 * @param {Uint8Array} [payload]
 * @returns {Uint8Array}
 */
export function serializeFrame(type, flags, streamId, payload = EMPTY) {
  const out = allocFrame(type, flags, streamId, payload.length);
  if (payload.length > 0) out.set(payload, FRAME_HEADER_SIZE);
  return out;
}

/**
 * Serialise a SETTINGS frame preserving entry order, or an empty SETTINGS ACK.
 * @param {Array<[number, number]>} entries
 * @param {boolean} [ack]
 * @returns {Uint8Array}
 */
export function settingsFrame(entries, ack = false) {
  if (ack) return allocFrame(FRAME.SETTINGS, FLAG.ACK, 0, 0);
  const out = allocFrame(FRAME.SETTINGS, 0, 0, entries.length * 6);
  let o = FRAME_HEADER_SIZE;
  for (const [id, value] of entries) {
    out[o] = (id >>> 8) & 0xff;
    out[o + 1] = id & 0xff;
    out[o + 2] = (value >>> 24) & 0xff;
    out[o + 3] = (value >>> 16) & 0xff;
    out[o + 4] = (value >>> 8) & 0xff;
    out[o + 5] = value & 0xff;
    o += 6;
  }
  return out;
}

/**
 * Serialise a WINDOW_UPDATE frame (RFC 9113 §6.9).
 * @param {number} streamId
 * @param {number} increment
 * @returns {Uint8Array}
 */
export function windowUpdateFrame(streamId, increment) {
  const out = allocFrame(FRAME.WINDOW_UPDATE, 0, streamId, 4);
  out[9] = (increment >>> 24) & 0x7f;
  out[10] = (increment >>> 16) & 0xff;
  out[11] = (increment >>> 8) & 0xff;
  out[12] = increment & 0xff;
  return out;
}

/**
 * Serialise a RST_STREAM frame (RFC 9113 §6.4).
 * @param {number} streamId
 * @param {number} errorCode
 * @returns {Uint8Array}
 */
export function rstStreamFrame(streamId, errorCode) {
  const out = allocFrame(FRAME.RST_STREAM, 0, streamId, 4);
  out[9] = (errorCode >>> 24) & 0xff;
  out[10] = (errorCode >>> 16) & 0xff;
  out[11] = (errorCode >>> 8) & 0xff;
  out[12] = errorCode & 0xff;
  return out;
}

/**
 * Serialise a PING frame (RFC 9113 §6.7).
 * @param {Uint8Array} opaque
 * @param {boolean} [ack]
 * @returns {Uint8Array}
 */
export function pingFrame(opaque, ack = false) {
  return serializeFrame(FRAME.PING, ack ? FLAG.ACK : 0, 0, opaque);
}

/**
 * Serialise a GOAWAY frame (RFC 9113 §6.8).
 * @param {number} lastStreamId
 * @param {number} errorCode
 * @param {Uint8Array} [debug]
 * @returns {Uint8Array}
 */
export function goawayFrame(lastStreamId, errorCode, debug = EMPTY) {
  const out = allocFrame(FRAME.GOAWAY, 0, 0, 8 + debug.length);
  out[9] = (lastStreamId >>> 24) & 0x7f;
  out[10] = (lastStreamId >>> 16) & 0xff;
  out[11] = (lastStreamId >>> 8) & 0xff;
  out[12] = lastStreamId & 0xff;
  out[13] = (errorCode >>> 24) & 0xff;
  out[14] = (errorCode >>> 16) & 0xff;
  out[15] = (errorCode >>> 8) & 0xff;
  out[16] = errorCode & 0xff;
  if (debug.length > 0) out.set(debug, 17);
  return out;
}

/**
 * Serialise a HEADERS frame with optional PRIORITY fields in a single allocation.
 * @param {number} streamId
 * @param {Uint8Array} block
 * @param {{ endStream?: boolean, endHeaders?: boolean,
 *   priority?: { exclusive?: boolean, streamDependency?: number, weight: number } | null }} [opts]
 * @returns {Uint8Array}
 */
export function headersFrame(
  streamId,
  block,
  { endStream = false, endHeaders = true, priority = null } = {},
) {
  let flags = 0;
  if (endStream) flags |= FLAG.END_STREAM;
  if (endHeaders) flags |= FLAG.END_HEADERS;
  if (!priority) return serializeFrame(FRAME.HEADERS, flags, streamId, block);

  flags |= FLAG.PRIORITY;
  const dep = priority.streamDependency ?? 0;
  const out = allocFrame(FRAME.HEADERS, flags, streamId, 5 + block.length);
  out[9] = ((dep >>> 24) & 0x7f) | (priority.exclusive ? 0x80 : 0);
  out[10] = (dep >>> 16) & 0xff;
  out[11] = (dep >>> 8) & 0xff;
  out[12] = dep & 0xff;
  out[13] = priority.weight & 0xff;
  if (block.length > 0) out.set(block, 14);
  return out;
}

/**
 * Serialise a CONTINUATION frame (RFC 9113 §6.10).
 * @param {number} streamId
 * @param {Uint8Array} block
 * @param {boolean} endHeaders
 * @returns {Uint8Array}
 */
export function continuationFrame(streamId, block, endHeaders) {
  return serializeFrame(FRAME.CONTINUATION, endHeaders ? FLAG.END_HEADERS : 0, streamId, block);
}

/**
 * Serialise a DATA frame (RFC 9113 §6.1).
 * @param {number} streamId
 * @param {Uint8Array} data
 * @param {boolean} endStream
 * @returns {Uint8Array}
 */
export function dataFrame(streamId, data, endStream) {
  return serializeFrame(FRAME.DATA, endStream ? FLAG.END_STREAM : 0, streamId, data);
}

// ---------------------------------------------------------------------- payload parsers

/**
 * Strip padding from a PADDED DATA/HEADERS payload.
 * @param {Uint8Array} payload
 * @returns {{ data: Uint8Array, padLength: number }}
 */
export function stripPadding(payload) {
  if (payload.length === 0) {
    throw new Http2Error(codes.HTTP2_PROTOCOL, 'PADDED frame has no pad length octet');
  }
  const padLength = payload[0];
  if (padLength >= payload.length) {
    throw new Http2Error(
      codes.HTTP2_PROTOCOL,
      `pad length ${padLength} is not smaller than the ${payload.length - 1} bytes that follow it`,
      { padLength, available: payload.length - 1 },
    );
  }
  return { data: payload.subarray(1, payload.length - padLength), padLength };
}

/**
 * Extract the header block fragment from a HEADERS payload, stripping PADDED and PRIORITY fields.
 * @param {Uint8Array} payload
 * @param {number} flags
 * @returns {Uint8Array}
 */
export function headersBlockFragment(payload, flags) {
  let p = payload;
  if (flags & FLAG.PADDED) p = stripPadding(p).data;
  if (flags & FLAG.PRIORITY) {
    if (p.length < 5) {
      throw new Http2Error(codes.HTTP2_FRAME_SIZE, 'HEADERS PRIORITY block is shorter than 5 bytes');
    }
    p = p.subarray(5);
  }
  return p;
}

/**
 * Parse a SETTINGS payload into [id, value] pairs.
 * @param {Uint8Array} payload
 * @returns {Array<[number, number]>}
 */
export function parseSettings(payload) {
  if (payload.length % 6 !== 0) {
    throw new Http2Error(
      codes.HTTP2_FRAME_SIZE,
      `SETTINGS payload of ${payload.length} bytes is not a multiple of 6`,
      { length: payload.length },
    );
  }
  const out = [];
  for (let o = 0; o < payload.length; o += 6) {
    out.push([readU16(payload, o), readU32(payload, o + 2)]);
  }
  return out;
}

/**
 * Parse a 4-byte WINDOW_UPDATE payload into its 31-bit increment.
 * @param {Uint8Array} payload
 * @returns {number}
 */
export function parseWindowUpdate(payload) {
  if (payload.length !== 4) {
    throw new Http2Error(
      codes.HTTP2_FRAME_SIZE,
      `WINDOW_UPDATE payload is ${payload.length} bytes, must be 4`,
      { length: payload.length },
    );
  }
  return readU32(payload, 0) & 0x7fffffff;
}

/**
 * Parse a 4-byte RST_STREAM payload into its 32-bit error code.
 * @param {Uint8Array} payload
 * @returns {number}
 */
export function parseRstStream(payload) {
  if (payload.length !== 4) {
    throw new Http2Error(
      codes.HTTP2_FRAME_SIZE,
      `RST_STREAM payload is ${payload.length} bytes, must be 4`,
      { length: payload.length },
    );
  }
  return readU32(payload, 0);
}

/**
 * Parse a GOAWAY payload (RFC 9113 §6.8).
 * @param {Uint8Array} payload
 * @returns {{ lastStreamId: number, errorCode: number, debug: Uint8Array }}
 */
export function parseGoaway(payload) {
  if (payload.length < 8) {
    throw new Http2Error(
      codes.HTTP2_FRAME_SIZE,
      `GOAWAY payload is ${payload.length} bytes, must be at least 8`,
      { length: payload.length },
    );
  }
  return {
    lastStreamId: readU32(payload, 0) & 0x7fffffff,
    errorCode: readU32(payload, 4),
    debug: payload.subarray(8),
  };
}
