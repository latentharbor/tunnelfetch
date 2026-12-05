// HTTP/1.1 response head parsing and body framing (RFC 9112 §4, §6.3).

import { HttpError, LimitError, codes } from '../errors.js';
import { deferred, latin1, utf8 } from '../util/bytes.js';
import { decodeChunked } from './chunked.js';
import { FIELD_VALUE_RE, parseContentLength, parseHeaderLine } from './grammar.js';

const LF = utf8('\n');
const STATUS_LINE_RE = /^HTTP\/(1\.[01]) ([0-9]{3})(?: (.*))?$/;

/** @private */
async function readHeadLine(reader, budget, what, code) {
  const raw = await reader.readUntil(LF, budget.left, what);
  budget.left -= raw.byteLength;
  const line = latin1(raw);
  if (line.length < 2 || !line.endsWith('\r\n')) {
    throw new HttpError(code, `${what}: line ended with bare LF, expected CRLF`, { line });
  }
  return line.slice(0, -2);
}

/** @private */
async function readOneHead(reader, budget) {
  const statusLine = await readHeadLine(reader, budget, 'status line', codes.HTTP_STATUS_LINE);
  const m = STATUS_LINE_RE.exec(statusLine);
  if (!m) {
    throw new HttpError(
      codes.HTTP_STATUS_LINE,
      `malformed status line ${JSON.stringify(statusLine)}`,
      { line: statusLine },
    );
  }
  const httpVersion = m[1];
  const status = Number(m[2]);
  const statusText = m[3] ?? '';
  if (status < 100) {
    throw new HttpError(codes.HTTP_STATUS_LINE, `status code ${m[2]} is not a valid status`, {
      status: m[2],
    });
  }
  if (!FIELD_VALUE_RE.test(statusText)) {
    throw new HttpError(codes.HTTP_STATUS_LINE, 'reason phrase contains a control byte', {
      line: statusLine,
    });
  }

  const headers = new Headers();
  const setCookie = [];
  for (;;) {
    const line = await readHeadLine(reader, budget, 'header field', codes.HTTP_HEADER);
    if (line === '') break;
    const [name, value] = parseHeaderLine(line, codes.HTTP_HEADER);
    if (name.toLowerCase() === 'set-cookie') setCookie.push(value);
    headers.append(name, value);
  }
  return { httpVersion, status, statusText, headers, setCookie };
}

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
export async function readResponseHead(reader, { maxHeaderBytes = 65536 } = {}) {
  const budget = { left: maxHeaderBytes };
  const informational = [];
  for (;;) {
    const head = await readOneHead(reader, budget);
    if (head.status >= 100 && head.status <= 199) {
      if (head.status === 101) {
        throw new HttpError(
          codes.HTTP_UPGRADE_UNEXPECTED,
          '101 Switching Protocols received, but no upgrade was offered',
          { statusText: head.statusText },
        );
      }
      informational.push({
        httpVersion: head.httpVersion,
        status: head.status,
        statusText: head.statusText,
        headers: head.headers,
      });
      continue;
    }
    return { ...head, informational };
  }
}

/** @private */
function listElements(value) {
  return value
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s !== '');
}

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
export function bodyFraming({ status, method, headers }) {
  if (method === 'HEAD' || (status >= 100 && status <= 199) || status === 204 || status === 304) {
    return { kind: 'none', keepAliveEligible: true };
  }
  if (method === 'CONNECT' && status >= 200 && status <= 299) {
    return { kind: 'none', keepAliveEligible: false };
  }

  const te = headers.get('transfer-encoding');
  const cl = headers.get('content-length');

  if (te !== null) {
    if (cl !== null) {
      throw new HttpError(
        codes.HTTP_FRAMING_AMBIGUOUS,
        `both Transfer-Encoding (${JSON.stringify(te)}) and Content-Length ` +
          `(${JSON.stringify(cl)}) are present; the message length is ambiguous`,
        { transferEncoding: te, contentLength: cl },
      );
    }
    const codings = listElements(te).map((s) => s.toLowerCase());
    if (codings.length === 0) {
      throw new HttpError(
        codes.HTTP_FRAMING_AMBIGUOUS,
        `Transfer-Encoding ${JSON.stringify(te)} names no transfer coding`,
        { transferEncoding: te },
      );
    }
    let chunkedCount = 0;
    for (let i = 0; i < codings.length; i++) {
      const coding = codings[i];
      if (coding !== 'chunked' && coding !== 'identity') {
        throw new HttpError(
          codes.HTTP_FRAMING_AMBIGUOUS,
          `transfer coding ${JSON.stringify(coding)} is not supported (only chunked/identity)`,
          { coding, transferEncoding: te },
        );
      }
      if (coding === 'chunked') {
        chunkedCount++;
        if (chunkedCount > 1 || i !== codings.length - 1) {
          throw new HttpError(
            codes.HTTP_FRAMING_AMBIGUOUS,
            `Transfer-Encoding ${JSON.stringify(te)} applies chunked more than once or not as the final coding`,
            { transferEncoding: te },
          );
        }
      }
    }
    if (chunkedCount === 1) {
      return { kind: 'chunked', keepAliveEligible: true };
    }
    return { kind: 'until-close', keepAliveEligible: false };
  }

  if (cl !== null) {
    const parsed = parseContentLength(cl);
    if (!parsed.ok) {
      const msg =
        parsed.reason === 'disagree'
          ? `multiple Content-Length values disagree: ${JSON.stringify(cl)}`
          : parsed.reason === 'overflow'
            ? `Content-Length ${cl} overflows a safe integer`
            : `Content-Length ${JSON.stringify(cl)} is not a non-negative integer`;
      throw new HttpError(codes.HTTP_FRAMING_AMBIGUOUS, msg, { contentLength: cl });
    }
    return { kind: 'content-length', length: parsed.length, keepAliveEligible: true };
  }

  return { kind: 'until-close', keepAliveEligible: false };
}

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
export function readResponseBody(reader, framing, { maxBytes = Infinity, deadlines = null } = {}) {
  if (framing.kind === 'none') {
    const stream = new ReadableStream(
      {
        start(c) {
          c.close();
        },
      },
      { highWaterMark: 0 },
    );
    return Object.assign(stream, {
      completed: Promise.resolve(true),
      trailers: Promise.resolve(null),
    });
  }

  if (framing.kind === 'chunked') {
    const { stream, trailers } = decodeChunked(reader, { maxBytes, deadlines });
    const completed = trailers.then((t) => t !== null);
    completed.catch(() => {});
    return Object.assign(stream, { completed, trailers });
  }

  if (framing.kind === 'content-length') {
    const length = framing.length;
    if (!Number.isSafeInteger(length) || length < 0) {
      throw new HttpError(codes.CONFIG_INVALID, `content-length framing with length ${length}`);
    }
    if (length > maxBytes) {
      throw new LimitError(
        codes.LIMIT_BODY,
        `declared Content-Length ${length} exceeds the ${maxBytes} byte limit`,
        { length, limit: maxBytes },
      );
    }
    const done = deferred();
    done.promise.catch(() => {});
    let remaining = length;
    const stream = new ReadableStream(
      {
        async pull(c) {
          if (remaining === 0) {
            deadlines?.dispose();
            c.close();
            done.resolve(true);
            return;
          }
          let chunk;
          try {
            const p = reader.readSome(Math.min(remaining, 65536));
            chunk = deadlines ? await deadlines.race(p) : await p;
          } catch (e) {
            deadlines?.dispose();
            done.reject(e);
            c.error(e);
            return;
          }
          if (chunk === null) {
            deadlines?.dispose();
            const err = new HttpError(
              codes.HTTP_BODY_TRUNCATED,
              `body ended after ${length - remaining} of the ${length} bytes declared by Content-Length`,
              { declared: length, got: length - remaining },
            );
            done.reject(err);
            c.error(err);
            return;
          }
          deadlines?.touch();
          remaining -= chunk.byteLength;
          c.enqueue(chunk);
          if (remaining === 0) {
            deadlines?.dispose();
            c.close();
            done.resolve(true);
          }
        },
        cancel() {
          deadlines?.dispose();
          done.resolve(false);
        },
      },
      { highWaterMark: 0 },
    );
    if (length === 0) {
      deadlines?.dispose();
      done.resolve(true);
    }
    return Object.assign(stream, { completed: done.promise, trailers: Promise.resolve(null) });
  }

  if (framing.kind === 'until-close') {
    const done = deferred();
    done.promise.catch(() => {});
    let total = 0;
    const stream = new ReadableStream(
      {
        async pull(c) {
          let chunk;
          try {
            const p = reader.readSome(65536);
            chunk = deadlines ? await deadlines.race(p) : await p;
          } catch (e) {
            deadlines?.dispose();
            done.reject(e);
            c.error(e);
            return;
          }
          if (chunk === null) {
            deadlines?.dispose();
            c.close();
            done.resolve(true);
            return;
          }
          total += chunk.byteLength;
          if (total > maxBytes) {
            deadlines?.dispose();
            const err = new LimitError(
              codes.LIMIT_BODY,
              `body reached ${total} bytes, over the ${maxBytes} byte limit`,
              { limit: maxBytes },
            );
            done.reject(err);
            c.error(err);
            return;
          }
          deadlines?.touch();
          c.enqueue(chunk);
        },
        cancel() {
          deadlines?.dispose();
          done.resolve(false);
        },
      },
      { highWaterMark: 0 },
    );
    return Object.assign(stream, { completed: done.promise, trailers: Promise.resolve(null) });
  }

  throw new HttpError(codes.CONFIG_INVALID, `unknown framing kind ${JSON.stringify(framing.kind)}`);
}
