// Shared HTTP/1.1 & HTTP/2 header field grammar and Content-Length validation (RFC 9110/9112).

import { HttpError } from '../errors.js';

/** RFC 9110 §5.6.2 token: 1*tchar. */
export const TOKEN_RE = /^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$/;

/** RFC 9110 §5.5 field-value content: HTAB / SP / VCHAR / obs-text (excludes NUL, CR, LF, C0, DEL). */
export const FIELD_VALUE_RE = /^[\t\x20-\x7e\x80-\xff]*$/;

/**
 * Parse one CRLF-stripped `name: value` header or trailer line, rejecting obs-fold,
 * non-token names, and control bytes in values.
 * @param {string} line
 * @param {string} code error code (e.g. HTTP_HEADER or HTTP_TRAILER)
 * @returns {[string, string]}
 */
export function parseHeaderLine(line, code) {
  if (line[0] === ' ' || line[0] === '\t') {
    throw new HttpError(code, 'header line starts with whitespace (obs-fold is rejected)', { line });
  }
  const colon = line.indexOf(':');
  if (colon <= 0) {
    throw new HttpError(code, `header line ${JSON.stringify(line)} has no name`, { line });
  }
  const name = line.slice(0, colon);
  if (!TOKEN_RE.test(name)) {
    throw new HttpError(code, `header name ${JSON.stringify(name)} is not an RFC 9110 token`, {
      name,
    });
  }
  const value = line.slice(colon + 1).replace(/^[ \t]+|[ \t]+$/g, '');
  if (!FIELD_VALUE_RE.test(value)) {
    throw new HttpError(code, `header ${name} value contains a control byte`, { name, value });
  }
  return [name, value];
}

/**
 * Parse a (possibly comma-folded) Content-Length header value per RFC 9110 §8.6.
 * Identical repeats are accepted; any disagreement, non-digit, or unsafe integer is rejected.
 * @param {string | null} raw
 * @returns {{ ok: true, length: number | null } | { ok: false, reason: 'invalid' | 'disagree' | 'overflow', raw: string }}
 */
export function parseContentLength(raw) {
  if (raw === null) return { ok: true, length: null };
  const parts = raw.split(',').map((s) => s.trim());
  const first = parts[0];
  for (const v of parts) {
    if (!/^[0-9]+$/.test(v)) return { ok: false, reason: 'invalid', raw };
    if (v !== first) return { ok: false, reason: 'disagree', raw };
  }
  const length = Number(first);
  if (!Number.isSafeInteger(length)) return { ok: false, reason: 'overflow', raw };
  return { ok: true, length };
}
