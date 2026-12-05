// Redirect policy: status eligibility, method/body rewriting, and cross-origin credential stripping.

import { HttpError, LimitError, ConfigError, codes } from '../errors.js';
import { OrderedHeaders } from './header-order.js';

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export const DEFAULT_MAX_REDIRECTS = 20;

/**
 * @param {number} status
 * @param {string} [_method]
 * @returns {boolean}
 */
export function shouldRedirect(status, _method) {
  return REDIRECT_STATUSES.has(status);
}

/** RFC 9110 s15.4 + browser-compatible 301/302 POST->GET rewrite. */
function rewriteMethod(status, method) {
  const m = method.toUpperCase();
  if (status === 303) return m === 'HEAD' ? 'HEAD' : 'GET';
  if ((status === 301 || status === 302) && m === 'POST') return 'GET';
  return m;
}

const DEFAULT_PORT = { 'http:': '80', 'https:': '443' };
const effectivePort = (url) => url.port || DEFAULT_PORT[url.protocol] || '';

/** Percent-encode raw latin-1 octets above 0x7F in Location; reject code units above 0xFF. */
function encodeLocationOctets(location) {
  let out = '';
  for (let i = 0; i < location.length; i++) {
    const cu = location.charCodeAt(i);
    if (cu <= 0x7f) out += location[i];
    else if (cu <= 0xff) out += '%' + cu.toString(16).toUpperCase().padStart(2, '0');
    else {
      throw new HttpError(
        codes.REDIRECT_INVALID_LOCATION,
        `Location contains code unit U+${cu.toString(16).toUpperCase().padStart(4, '0')}, ` +
          'which cannot appear in a header value decoded from the wire',
        { location },
      );
    }
  }
  return out;
}

/**
 * Resolve a Location header against `currentUrl`, enforcing the http(s) scheme allow-list.
 * @param {URL} currentUrl
 * @param {string | null | undefined} location
 * @returns {URL}
 */
export function resolveLocation(currentUrl, location) {
  if (location === null || location === undefined || location.trim() === '') {
    throw new HttpError(
      codes.REDIRECT_INVALID_LOCATION,
      'redirect response has no usable Location header',
      { location: location ?? null },
    );
  }
  const trimmed = location.trim();
  const encoded = encodeLocationOctets(trimmed);
  let next;
  try {
    next = new URL(encoded, currentUrl);
  } catch {
    throw new HttpError(codes.REDIRECT_INVALID_LOCATION, `Location "${trimmed}" does not parse`, {
      location: trimmed,
    });
  }
  if (next.protocol !== 'http:' && next.protocol !== 'https:') {
    throw new HttpError(
      codes.REDIRECT_SCHEME,
      `redirect to unsupported scheme "${next.protocol.slice(0, -1)}" refused (${trimmed})`,
      { scheme: next.protocol.slice(0, -1), location: trimmed },
    );
  }
  if (!trimmed.includes('#') && currentUrl.hash) next.hash = currentUrl.hash;
  return next;
}

const BODY_HEADERS = ['content-length', 'content-type', 'content-encoding', 'transfer-encoding'];
const CREDENTIAL_HEADERS = ['authorization', 'cookie', 'proxy-authorization'];

/**
 * @typedef {Uint8Array | string | ReadableStream<Uint8Array> | null} RedirectBody
 * @typedef {object} RedirectableRequest
 * @property {string} method
 * @property {string | URL} url
 * @property {Headers | OrderedHeaders | Record<string, string>} [headers]
 * @property {RedirectBody} [body]
 */

/**
 * @typedef {object} NextRequest
 * @property {string} method
 * @property {URL} url
 * @property {Headers | OrderedHeaders} headers
 * @property {RedirectBody} body
 */

/**
 * @typedef {object} NextRequestOptions
 * @property {number} [maxRedirects] default 20
 * @property {string[]} [history] shared across every hop of one logical fetch
 */

/**
 * Compute the follow-up request for a redirect response.
 * Preserves `OrderedHeaders` order and casing when provided, strips cross-origin credentials,
 * strips `Referer` on HTTPS->HTTP downgrades, and enforces hop budget and loop detection.
 *
 * @param {RedirectableRequest} current
 * @param {{ status: number, headers: Headers | Record<string, string> }} response
 * @param {NextRequestOptions} [options]
 * @returns {NextRequest}
 */
export function nextRequest(current, response, options = {}) {
  const { maxRedirects = DEFAULT_MAX_REDIRECTS, history = [] } = options;
  const status = response.status;
  if (!shouldRedirect(status)) {
    throw new ConfigError(codes.CONFIG_INVALID, `status ${status} is not a redirect`, { status });
  }
  if (history.length >= maxRedirects) {
    throw new LimitError(
      codes.LIMIT_REDIRECTS,
      `stopped after ${history.length} redirects (limit ${maxRedirects})`,
      { limit: maxRedirects },
    );
  }

  const currentUrl = current.url instanceof URL ? current.url : new URL(current.url);
  const responseHeaders =
    response.headers instanceof Headers ? response.headers : new Headers(response.headers ?? {});

  const nextUrl = resolveLocation(currentUrl, responseHeaders.get('location'));
  const origMethod = (current.method ?? 'GET').toUpperCase();
  const method = rewriteMethod(status, origMethod);
  const methodRewritten = method !== origMethod;

  const keyOf = (m, u) => {
    const bare = new URL(u);
    bare.hash = '';
    return `${m} ${bare.href}`;
  };
  history.push(keyOf(origMethod, currentUrl));
  const nextKey = keyOf(method, nextUrl);
  if (history.includes(nextKey)) {
    throw new HttpError(codes.REDIRECT_LOOP, `redirect loop: already visited ${nextKey}`, {
      key: nextKey,
      hops: history.length,
    });
  }

  const headers =
    current.headers instanceof OrderedHeaders
      ? current.headers.clone()
      : new Headers(current.headers ?? {});

  const schemeChanged = nextUrl.protocol !== currentUrl.protocol;
  const hostChanged = nextUrl.hostname !== currentUrl.hostname;
  const portChanged = effectivePort(nextUrl) !== effectivePort(currentUrl);
  if (schemeChanged || hostChanged || portChanged) {
    for (const h of CREDENTIAL_HEADERS) headers.delete(h);
  }
  // Never leak HTTPS Referer URLs over cleartext HTTP on protocol downgrade (RFC 9110 s10.1.3).
  if (currentUrl.protocol === 'https:' && nextUrl.protocol === 'http:') {
    headers.delete('referer');
  }
  headers.delete('host');

  let body = current.body ?? null;
  if (methodRewritten) {
    body = null;
    for (const h of BODY_HEADERS) headers.delete(h);
  } else if (status === 307 || status === 308) {
    if (typeof ReadableStream !== 'undefined' && body instanceof ReadableStream) {
      throw new ConfigError(
        codes.CONFIG_INVALID,
        `${status} redirect requires replaying the request body, but the body is a stream ` +
          'that cannot be replayed; buffer the body to follow this redirect',
        { reason: 'body-not-replayable', status },
      );
    }
  }

  return { method, url: nextUrl, headers, body };
}
