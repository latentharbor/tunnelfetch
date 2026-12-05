// Content-Encoding advertisement/decoding and charset sniffing.

import { HttpError, LimitError, TunnelFetchError, codes } from '../errors.js';

/** Default Accept-Encoding matching what DecompressionStream supports natively. */
export const ACCEPT_ENCODING = 'gzip, deflate';

/** Maximum stacked Content-Encoding layers accepted per response. */
const MAX_ENCODINGS = 5;

/** Codings decoded natively by the runtime; not overridable. */
const BUILT_IN = new Set(['gzip', 'x-gzip', 'deflate', 'identity']);

/** HTTP token pattern (RFC 9110 s5.6.2). */
const TOKEN = /^[!#$%&'*+\-.^_`|~0-9a-z]+$/;

/**
 * Compute Accept-Encoding for the caller's registered decoders, validating each entry and
 * deduplicating case variants while preserving registration order.
 *
 * @param {Record<string, BodyDecoder> | null | undefined} decoders
 * @returns {string}
 */
export function acceptEncodingFor(decoders) {
  if (!decoders) return ACCEPT_ENCODING;
  const extra = [];
  const seen = new Set();
  for (const name of Object.keys(decoders)) {
    const coding = name.toLowerCase();
    if (!TOKEN.test(coding)) {
      throw new HttpError(
        codes.HTTP_CONTENT_ENCODING,
        `"${name}" is not a valid content-coding name; expected an HTTP token`,
        { coding: name },
      );
    }
    if (BUILT_IN.has(coding)) {
      throw new HttpError(
        codes.HTTP_CONTENT_ENCODING,
        `"${coding}" is decoded by the runtime natively and cannot be replaced; remove it from ` +
          '`decoders`. Only codings this runtime has no decoder for can be supplied.',
        { coding },
      );
    }
    if (typeof decoders[name] !== 'function') {
      throw new HttpError(
        codes.HTTP_CONTENT_ENCODING,
        `the decoder registered for "${coding}" is not a function`,
        { coding },
      );
    }
    if (!seen.has(coding)) {
      seen.add(coding);
      extra.push(coding);
    }
  }
  return extra.length ? `${ACCEPT_ENCODING}, ${extra.join(', ')}` : ACCEPT_ENCODING;
}

const KNOWN_UNSUPPORTED = new Set(['br', 'zstd', 'compress', 'x-compress']);

/** BYOB view size for draining DecompressionStream output (16 KiB optimal on edge runtimes). */
const DECOMPRESS_READ_BYTES = 16384;

/**
 * One native decompression stage with deflate zlib-vs-raw sniffing and decoded-size enforcement.
 * @param {ReadableStream<Uint8Array>} source
 * @param {string} coding
 * @param {number} [maxBytes]
 * @returns {ReadableStream<Uint8Array>}
 */
function decompressionStage(source, coding, maxBytes = Infinity) {
  let produced = 0;
  const srcReader = source.getReader();
  /** @type {Promise<void> | null} */
  let pumpDone = null;

  const ready = (async () => {
    const head = [];
    let headLen = 0;
    while (headLen < 2) {
      const { value, done } = await srcReader.read();
      if (done) break;
      if (value && value.byteLength) {
        head.push(value);
        headLen += value.byteLength;
      }
    }
    if (headLen === 0) return null;

    let format = coding;
    if (coding === 'deflate') {
      const b0 = headLen >= 1 ? firstBytes(head, 0) : -1;
      const b1 = headLen >= 2 ? firstBytes(head, 1) : -1;
      const isZlib = b1 >= 0 && (b0 & 0x0f) === 8 && ((b0 << 8) | b1) % 31 === 0;
      format = isZlib ? 'deflate' : 'deflate-raw';
    }
    const ds = new DecompressionStream(format);
    const dsWriter = ds.writable.getWriter();
    pumpDone = (async () => {
      try {
        for (const chunk of head) await dsWriter.write(chunk);
        for (;;) {
          const { value, done } = await srcReader.read();
          if (done) break;
          if (value && value.byteLength) await dsWriter.write(value);
        }
        await dsWriter.close();
      } catch (e) {
        await dsWriter.abort(e).catch(() => {});
        await srcReader.cancel(e).catch(() => {});
        throw e;
      }
    })();
    pumpDone.catch(() => {});
    return ds;
  })();
  ready.catch(() => {});

  // Uncapped native relay fast path when IdentityTransformStream is available.
  if (maxBytes === Infinity && typeof globalThis.IdentityTransformStream === 'function') {
    const relay = new globalThis.IdentityTransformStream();
    (async () => {
      let preReadyDone = false;
      const probe = relay.writable.getWriter();
      probe.closed.catch((reason) => {
        if (!preReadyDone) {
          preReadyDone = true;
          void srcReader.cancel(reason).catch(() => {});
        }
      });
      let ds;
      try {
        ds = await ready;
      } finally {
        preReadyDone = true;
        probe.releaseLock();
      }
      if (ds === null) {
        await relay.writable.close().catch(() => {});
        return;
      }
      await ds.readable.pipeTo(relay.writable, { preventAbort: true, preventClose: true });
      if (pumpDone) await pumpDone;
      await relay.writable.close();
    })().catch(async (e) => {
      const err = wrapCoding(coding, e);
      await srcReader.cancel(err).catch(() => {});
      await relay.writable.abort(err).catch(() => {});
    });
    return relay.readable;
  }

  /** @type {ReadableStreamBYOBReader | ReadableStreamDefaultReader<Uint8Array> | null} */
  let out = null;
  let byob = false;
  const wrap = (e) => wrapCoding(coding, e);

  return new ReadableStream({
    async pull(c) {
      try {
        const ds = await ready;
        if (ds === null) {
          c.close();
          return;
        }
        if (out === null) {
          try {
            out = ds.readable.getReader({ mode: 'byob' });
            byob = true;
          } catch {
            out = ds.readable.getReader();
          }
        }
        for (;;) {
          const { value, done } = byob
            ? await /** @type {ReadableStreamBYOBReader} */ (out)
                .read(new Uint8Array(DECOMPRESS_READ_BYTES))
            : await /** @type {ReadableStreamDefaultReader<Uint8Array>} */ (out).read();
          if (done) {
            if (pumpDone) await pumpDone;
            c.close();
            return;
          }
          if (value.byteLength === 0) continue;
          produced += value.byteLength;
          if (produced > maxBytes) {
            throw new LimitError(
              codes.LIMIT_BODY,
              `decoded body exceeded maxBodyBytes: ${produced} bytes of "${coding}" output past a ` +
                `${maxBytes} byte cap. The compressed body was within the cap; the decompressed ` +
                'one is what a gzip bomb inflates.',
              { coding, produced, maxBytes },
            );
          }
          c.enqueue(value);
          return;
        }
      } catch (e) {
        const err = wrap(e);
        await srcReader.cancel(err).catch(() => {});
        if (out) await out.cancel(err).catch(() => {});
        c.error(err);
      }
    },
    async cancel(reason) {
      await srcReader.cancel(reason).catch(() => {});
      try {
        if (out) {
          await out.cancel(reason);
        } else {
          const ds = await ready.catch(() => null);
          if (ds) await ds.readable.cancel(reason);
        }
      } catch {
        /* already errored */
      }
    },
  });
}

/**
 * Bound a caller-supplied decoder's decoded output at `maxBytes` (fail-closed).
 * @param {ReadableStream<Uint8Array>} source
 * @param {string} coding
 * @param {number} maxBytes
 * @returns {ReadableStream<Uint8Array>}
 */
function capDecodedOutput(source, coding, maxBytes) {
  let produced = 0;
  const reader = source.getReader();
  return new ReadableStream({
    async pull(c) {
      try {
        for (;;) {
          const { value, done } = await reader.read();
          if (done) {
            c.close();
            return;
          }
          if (!value || value.byteLength === 0) continue;
          produced += value.byteLength;
          if (produced > maxBytes) {
            throw new LimitError(
              codes.LIMIT_BODY,
              `decoded body exceeded maxBodyBytes: ${produced} bytes of "${coding}" output past a ` +
                `${maxBytes} byte cap. The coded body was within the cap; the decoded one is what a ` +
                'decompression bomb inflates — the registered decoder for this coding does not stop it.',
              { coding, produced, maxBytes },
            );
          }
          c.enqueue(value);
          return;
        }
      } catch (e) {
        await reader.cancel(e).catch(() => {});
        c.error(e);
      }
    },
    async cancel(reason) {
      await reader.cancel(reason).catch(() => {});
    },
  });
}

/** Preserve typed package errors; wrap raw runtime/zlib errors naming the coding. */
function wrapCoding(coding, e) {
  return e instanceof TunnelFetchError
    ? e
    : new HttpError(codes.HTTP_CONTENT_ENCODING, `decoding "${coding}" failed: ${e?.message ?? e}`, {
        coding,
      });
}

function firstBytes(chunks, i) {
  for (const c of chunks) {
    if (i < c.byteLength) return c[i];
    i -= c.byteLength;
  }
  return -1;
}

/**
 * Caller-supplied streaming content decoder: coded bytes in, decoded bytes out.
 * @typedef {(stream: ReadableStream<Uint8Array>) => ReadableStream<Uint8Array>} BodyDecoder
 */

// RFC 1951 deflate/gzip maximum theoretical expansion ratio is 1032:1 (258-byte match in 2 bits).
// Any single-layer gzip/deflate body with verified Content-Length <= floor(maxBytes / 1032) is
// mathematically incapable of exceeding maxBytes and can safely take the zero-JS native relay.
const MAX_DEFLATE_EXPANSION = 1032;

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
export function decodeBody(
  stream,
  contentEncoding,
  decoders = null,
  maxBytes = Infinity,
  declaredWireLength = null,
) {
  const custom = (coding) => {
    if (!decoders) return null;
    for (const name of Object.keys(decoders)) {
      if (name.toLowerCase() === coding) return decoders[name];
    }
    return null;
  };
  const codings = (contentEncoding ?? '')
    .split(',')
    .map((c) => c.trim().toLowerCase())
    .filter((c) => c !== '');

  if (codings.length > MAX_ENCODINGS) {
    throw new HttpError(
      codes.HTTP_CONTENT_ENCODING,
      `too many Content-Encoding layers (${codings.length}, max ${MAX_ENCODINGS})`,
      { count: codings.length, limit: MAX_ENCODINGS },
    );
  }

  for (const coding of codings) {
    if (BUILT_IN.has(coding)) continue;
    if (custom(coding)) continue;
    if (KNOWN_UNSUPPORTED.has(coding)) {
      throw new HttpError(
        codes.HTTP_CONTENT_ENCODING,
        `Content-Encoding "${coding}" is not decodable: no decoder is registered for it and this ` +
          "runtime's DecompressionStream " +
          'supports only gzip/deflate/deflate-raw, which is why this client does not advertise ' +
          `"${coding}" in Accept-Encoding — the server should not have sent it. Pass ` +
          `\`decoders: { '${coding}': fn }\` to supply one.`,
        { coding },
      );
    }
    throw new HttpError(codes.HTTP_CONTENT_ENCODING, `unknown Content-Encoding "${coding}"`, {
      coding,
    });
  }

  const nonIdentity = codings.filter((c) => c !== 'identity');
  const safeNativeSingle =
    nonIdentity.length === 1 &&
    declaredWireLength !== null &&
    Number.isSafeInteger(declaredWireLength) &&
    declaredWireLength >= 0 &&
    declaredWireLength * MAX_DEFLATE_EXPANSION <= maxBytes;

  let out = stream;
  for (let i = codings.length - 1; i >= 0; i--) {
    const coding = codings[i];
    if (coding === 'identity') continue;
    const fn = BUILT_IN.has(coding) ? null : custom(coding);
    if (fn) {
      const staged = fn(out);
      if (!staged || typeof staged.getReader !== 'function') {
        throw new HttpError(
          codes.HTTP_CONTENT_ENCODING,
          `the decoder for "${coding}" did not return a ReadableStream`,
          { coding },
        );
      }
      out = Number.isFinite(maxBytes) ? capDecodedOutput(staged, coding, maxBytes) : staged;
      continue;
    }
    out = decompressionStage(
      out,
      coding === 'x-gzip' ? 'gzip' : coding,
      safeNativeSingle ? Infinity : maxBytes,
    );
  }
  return out;
}

// --------------------------------------------------------------------------- charset

/**
 * Extract the charset parameter from a Content-Type header value.
 * @param {string | null | undefined} contentType
 * @returns {string | null}
 */
export function charsetFromContentType(contentType) {
  if (!contentType) return null;
  const re = /;\s*([^=;\s]+)\s*=\s*("(?:[^"\\]|\\.)*"|[^;]*)/g;
  let m;
  let charset = null;
  while ((m = re.exec(contentType)) !== null) {
    if (m[1].toLowerCase() !== 'charset') continue;
    let v = m[2].trim();
    if (v.length >= 2 && v[0] === '"' && v.at(-1) === '"') {
      v = v.slice(1, -1).replace(/\\(.)/g, '$1');
    }
    if (v !== '') charset = v.toLowerCase();
  }
  return charset;
}

function bomCharset(bytes) {
  if (!bytes || bytes.byteLength < 2) return null;
  if (bytes.byteLength >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return 'utf-8';
  }
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return 'utf-16be';
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return 'utf-16le';
  return null;
}

function metaCharset(bytes) {
  const window = bytes.subarray(0, 1024);
  let s = '';
  for (let i = 0; i < window.byteLength; i++) s += String.fromCharCode(window[i]);
  s = s.toLowerCase();
  const tagRe = /<meta\b[^>]*>/g;
  let tag;
  while ((tag = tagRe.exec(s)) !== null) {
    const m = /charset\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s;"'>]+))/.exec(tag[0]);
    if (m) {
      const label = (m[1] ?? m[2] ?? m[3] ?? '').trim();
      if (label) return label;
    }
  }
  return null;
}

/**
 * Determine response body charset: BOM > Content-Type > HTML `<meta>` prescan > utf-8.
 * @param {string | null | undefined} contentType
 * @param {Uint8Array} [bodyPrefix]
 * @returns {string}
 */
export function charsetFor(contentType, bodyPrefix) {
  const bom = bodyPrefix ? bomCharset(bodyPrefix) : null;
  if (bom) return bom;
  const declared = charsetFromContentType(contentType);
  if (declared) return declared;
  const mime = (contentType ?? '').split(';')[0].trim().toLowerCase();
  if (mime === 'text/html' && bodyPrefix) {
    const meta = metaCharset(bodyPrefix);
    if (meta) return meta.toLowerCase();
  }
  return 'utf-8';
}

/**
 * Decode bytes with a WHATWG encoding label, throwing HttpError(HTTP_CHARSET) on unknown labels.
 * @param {Uint8Array} bytes
 * @param {string} [charset]
 * @returns {string}
 */
export function decodeText(bytes, charset = 'utf-8') {
  let decoder;
  try {
    decoder = new TextDecoder(charset);
  } catch {
    throw new HttpError(
      codes.HTTP_CHARSET,
      `charset label "${charset}" is not a supported encoding`,
      { charset },
    );
  }
  return decoder.decode(bytes);
}
