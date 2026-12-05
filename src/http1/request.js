// HTTP/1.1 request head serialiser (RFC 9110 / RFC 9112).

import { HttpError, codes } from '../errors.js';
import { TOKEN_RE, FIELD_VALUE_RE } from './grammar.js';

// Printable ASCII with no whitespace: origin-form, absolute-form, authority-form, or '*'.
const TARGET_RE = /^[\x21-\x7e]+$/;
const VERSIONS = new Set(['1.0', '1.1']);

/** @private */
function latin1Bytes(s) {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

/**
 * @typedef {object} RequestHead
 * @property {string} method RFC 9110 token, sent verbatim
 * @property {string} target pre-encoded request-target
 * @property {Headers | Iterable<[string, string]>} [headers]
 * @property {'1.0' | '1.1'} [httpVersion] default '1.1'
 */

/**
 * Serialise an HTTP/1.x request head, rejecting any input forbidden by RFC 9110 grammar.
 * Pair iterables preserve caller order; Headers instances use their own iteration order.
 * @param {RequestHead} req
 * @returns {Uint8Array}
 */
export function serializeRequestHead({ method, target, headers = [], httpVersion = '1.1' }) {
  if (typeof method !== 'string' || !TOKEN_RE.test(method)) {
    throw new HttpError(
      codes.HTTP_REQUEST_LINE,
      `method ${JSON.stringify(method)} is not an RFC 9110 token`,
      { method },
    );
  }
  if (typeof target !== 'string' || !TARGET_RE.test(target)) {
    throw new HttpError(
      codes.HTTP_REQUEST_LINE,
      `request-target ${JSON.stringify(target)} contains whitespace, control bytes, or ` +
        'non-ASCII; targets must arrive here already encoded',
      { target },
    );
  }
  if (!VERSIONS.has(httpVersion)) {
    throw new HttpError(
      codes.HTTP_REQUEST_LINE,
      `httpVersion ${JSON.stringify(httpVersion)} is not supported (only 1.0 and 1.1)`,
      { httpVersion },
    );
  }
  if (headers === null || typeof headers[Symbol.iterator] !== 'function') {
    throw new HttpError(
      codes.HTTP_HEADER,
      'headers must be a Headers instance or an iterable of [name, value] pairs',
    );
  }

  let head = `${method} ${target} HTTP/${httpVersion}\r\n`;
  for (const entry of headers) {
    if (!Array.isArray(entry) || entry.length !== 2) {
      throw new HttpError(
        codes.HTTP_HEADER,
        'each header entry must be a [name, value] 2-element array',
      );
    }
    const name = String(entry[0]);
    const rawValue = String(entry[1]);
    if (!TOKEN_RE.test(name)) {
      throw new HttpError(
        codes.HTTP_HEADER,
        `header name ${JSON.stringify(name)} is not an RFC 9110 token`,
        { name },
      );
    }
    // Single-pass validation for the happy path; diagnose the exact violation only on failure.
    if (!FIELD_VALUE_RE.test(rawValue)) {
      if (/[\r\n\0]/.test(rawValue)) {
        throw new HttpError(
          codes.HTTP_HEADER,
          `header ${name} value ${JSON.stringify(rawValue)} contains CR, LF, or NUL ` +
            '(header injection rejected)',
          { name, value: rawValue },
        );
      }
      for (let i = 0; i < rawValue.length; i++) {
        if (rawValue.charCodeAt(i) > 0xff) {
          throw new HttpError(
            codes.HTTP_HEADER,
            `header ${name} value contains U+${rawValue.codePointAt(i).toString(16)} which is not ` +
              'representable as a single octet',
            { name, value: rawValue },
          );
        }
      }
      throw new HttpError(
        codes.HTTP_HEADER,
        `header ${name} value contains a control byte the RFC 9110 field-value grammar forbids`,
        { name, value: rawValue },
      );
    }
    const value = rawValue.replace(/^[ \t]+|[ \t]+$/g, '');
    head += `${name}: ${value}\r\n`;
  }
  head += '\r\n';
  return latin1Bytes(head);
}
