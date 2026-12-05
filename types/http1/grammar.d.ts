/**
 * Parse one CRLF-stripped `name: value` header or trailer line, rejecting obs-fold,
 * non-token names, and control bytes in values.
 * @param {string} line
 * @param {string} code error code (e.g. HTTP_HEADER or HTTP_TRAILER)
 * @returns {[string, string]}
 */
export function parseHeaderLine(line: string, code: string): [string, string];
/**
 * Parse a (possibly comma-folded) Content-Length header value per RFC 9110 §8.6.
 * Identical repeats are accepted; any disagreement, non-digit, or unsafe integer is rejected.
 * @param {string | null} raw
 * @returns {{ ok: true, length: number | null } | { ok: false, reason: 'invalid' | 'disagree' | 'overflow', raw: string }}
 */
export function parseContentLength(raw: string | null): {
    ok: true;
    length: number | null;
} | {
    ok: false;
    reason: "invalid" | "disagree" | "overflow";
    raw: string;
};
/** RFC 9110 §5.6.2 token: 1*tchar. */
export const TOKEN_RE: RegExp;
/** RFC 9110 §5.5 field-value content: HTAB / SP / VCHAR / obs-text (excludes NUL, CR, LF, C0, DEL). */
export const FIELD_VALUE_RE: RegExp;
