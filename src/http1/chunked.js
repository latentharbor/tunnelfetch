// Chunked transfer-coding decoder (RFC 9112 §7.1).

import { HttpError, LimitError, codes } from '../errors.js';
import { deferred, latin1, utf8, UnexpectedEofError } from '../util/bytes.js';
import { parseHeaderLine } from './grammar.js';

const LF = utf8('\n');

// chunk-size [chunk-ext]: hex digits, optional BWS + ';'-prefixed extension with no control bytes.
const SIZE_LINE_RE = /^([0-9A-Fa-f]+)(?:[ \t]*;[\t\x20-\x7e\x80-\xff]*)?$/;

const CHUNK_LINE_MAX = 1024;

/** @private */
async function readChunkLine(reader, what) {
  let raw;
  try {
    raw = await reader.readUntil(LF, CHUNK_LINE_MAX, what);
  } catch (e) {
    if (e instanceof UnexpectedEofError) {
      throw new HttpError(codes.HTTP_BODY_TRUNCATED, `stream ended inside ${what}`, {
        what,
        got: e.detail?.got,
      });
    }
    if (e instanceof LimitError) {
      throw new HttpError(codes.HTTP_CHUNK, `${what} exceeded ${CHUNK_LINE_MAX} bytes`, { what });
    }
    throw e;
  }
  const line = latin1(raw);
  if (line.length < 2 || !line.endsWith('\r\n')) {
    throw new HttpError(codes.HTTP_CHUNK, `${what} ended with bare LF, expected CRLF`, {
      what,
      line,
    });
  }
  return line.slice(0, -2);
}

/** @private */
async function readTrailers(reader, maxTrailerBytes) {
  const trailers = new Headers();
  let left = maxTrailerBytes;
  for (;;) {
    let raw;
    try {
      raw = await reader.readUntil(LF, left, 'trailer section');
    } catch (e) {
      if (e instanceof UnexpectedEofError) {
        throw new HttpError(
          codes.HTTP_BODY_TRUNCATED,
          'stream ended inside the trailer section, before the terminal CRLF',
        );
      }
      throw e;
    }
    left -= raw.byteLength;
    const line = latin1(raw);
    if (line.length < 2 || !line.endsWith('\r\n')) {
      throw new HttpError(codes.HTTP_TRAILER, 'trailer line ended with bare LF, expected CRLF', {
        line,
      });
    }
    const s = line.slice(0, -2);
    if (s === '') return trailers;
    const [name, value] = parseHeaderLine(s, codes.HTTP_TRAILER);
    trailers.append(name, value);
  }
}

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
export function decodeChunked(
  reader,
  { maxBytes = Infinity, maxChunkSize = 64 * 1024 * 1024, maxTrailerBytes = 8192, deadlines = null } = {},
) {
  let state = 'size';
  let remaining = 0;
  let total = 0;
  const t = deferred();
  t.promise.catch(() => {});

  async function drive(c) {
    for (;;) {
      if (state === 'size') {
        const line = await readChunkLine(reader, 'chunk size line');
        const m = SIZE_LINE_RE.exec(line);
        if (!m) {
          throw new HttpError(
            codes.HTTP_CHUNK,
            `malformed chunk size line ${JSON.stringify(line)}`,
            { line },
          );
        }
        const size = parseInt(m[1], 16);
        if (!Number.isSafeInteger(size)) {
          throw new HttpError(
            codes.HTTP_CHUNK,
            `chunk size 0x${m[1]} overflows a safe integer`,
            { hex: m[1] },
          );
        }
        if (size > maxChunkSize) {
          throw new HttpError(
            codes.HTTP_CHUNK,
            `chunk size ${size} exceeds maxChunkSize ${maxChunkSize}`,
            { size, limit: maxChunkSize },
          );
        }
        if (size === 0) {
          const trailers = await readTrailers(reader, maxTrailerBytes);
          state = 'done';
          deadlines?.dispose();
          t.resolve(trailers);
          c.close();
          return;
        }
        if (total + size > maxBytes) {
          throw new LimitError(
            codes.LIMIT_BODY,
            `chunked body reached ${total + size} bytes, over the ${maxBytes} byte limit`,
            { limit: maxBytes },
          );
        }
        remaining = size;
        state = 'data';
      } else if (state === 'data') {
        const chunk = await reader.readSome(Math.min(remaining, 65536));
        if (chunk === null) {
          throw new HttpError(
            codes.HTTP_BODY_TRUNCATED,
            `stream ended with ${remaining} bytes of a chunk unread`,
            { remaining },
          );
        }
        remaining -= chunk.byteLength;
        total += chunk.byteLength;
        if (remaining === 0) state = 'data-crlf';
        deadlines?.touch();
        c.enqueue(chunk);
        return;
      } else if (state === 'data-crlf') {
        let two;
        try {
          two = await reader.readExactly(2, 'CRLF after chunk data');
        } catch (e) {
          if (e instanceof UnexpectedEofError) {
            throw new HttpError(
              codes.HTTP_BODY_TRUNCATED,
              'stream ended after chunk data, before its CRLF',
            );
          }
          throw e;
        }
        if (two[0] !== 0x0d || two[1] !== 0x0a) {
          const got = `0x${two[0].toString(16)} 0x${two[1].toString(16)}`;
          throw new HttpError(codes.HTTP_CHUNK, `chunk data not followed by CRLF (got ${got})`, {
            got: [two[0], two[1]],
          });
        }
        state = 'size';
      } else {
        deadlines?.dispose();
        c.close();
        return;
      }
    }
  }

  const stream = new ReadableStream(
    {
      async pull(c) {
        try {
          await (deadlines ? deadlines.race(drive(c)) : drive(c));
        } catch (e) {
          state = 'done';
          deadlines?.dispose();
          t.reject(e);
          c.error(e);
        }
      },
      cancel() {
        state = 'done';
        deadlines?.dispose();
        t.resolve(null);
      },
    },
    { highWaterMark: 0 },
  );

  return { stream, trailers: t.promise };
}
