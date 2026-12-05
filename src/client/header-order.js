// Request header order and case preservation (HTTP/1.1 keeps case; HTTP/2 lowercases on emit).

import { HttpError, codes } from '../errors.js';

/** Default request header order matching curl 8.21.0; `'*'` marks where unnamed headers go. */
export const CURL_HEADER_ORDER = Object.freeze([
  'host',
  'user-agent',
  'accept',
  'accept-encoding',
  '*',
  'connection',
  'content-length',
  'content-type',
]);

/** @type {WeakMap<readonly string[], { rank: Map<string, number>, fallback: number }>} */
const orderCache = new WeakMap();

/** @param {readonly string[]} order */
function rankFor(order) {
  let cached = orderCache.get(order);
  if (cached) return cached;
  const rank = new Map();
  let star = -1;
  for (let i = 0; i < order.length; i++) {
    const name = order[i];
    if (name === '*') star = i;
    else rank.set(name, i);
  }
  cached = { rank, fallback: star === -1 ? order.length : star };
  orderCache.set(order, cached);
  return cached;
}

/**
 * Ordered, case-preserving HTTP header list with case-insensitive lookup and cached lowercased names.
 */
export class OrderedHeaders {
  /** @param {OrderedHeaders | Headers | Iterable<[string, string]> | Record<string, string> | null} [init] */
  constructor(init = null) {
    /** @private @type {Array<[string, string, string]>} [name, value, lowerName] */
    this._entries = [];
    if (init == null) return;
    if (init instanceof OrderedHeaders) {
      this._entries = init._entries.map(([n, v, l]) => [n, v, l]);
      return;
    }
    const pairs =
      typeof (/** @type {any} */ (init)[Symbol.iterator]) === 'function'
        ? /** @type {Iterable<[string, string]>} */ (init)
        : Object.entries(init);
    for (const [name, value] of pairs) this.append(name, value);
  }

  /** @private @param {string} lower */
  _indexOf(lower) {
    for (let i = 0; i < this._entries.length; i++) {
      if (this._entries[i][2] === lower) return i;
    }
    return -1;
  }

  /** @param {string} name @returns {boolean} */
  has(name) {
    return this._indexOf(String(name).toLowerCase()) !== -1;
  }

  /**
   * Comma-joined when a field appears more than once, matching `Headers.get`.
   * @param {string} name
   * @returns {string | null}
   */
  get(name) {
    const lower = String(name).toLowerCase();
    let out = null;
    for (let i = 0; i < this._entries.length; i++) {
      if (this._entries[i][2] === lower) {
        out = out === null ? this._entries[i][1] : `${out}, ${this._entries[i][1]}`;
      }
    }
    return out;
  }

  /**
   * Replace in place when already present (preserving position and collapsing duplicates).
   * @param {string} name
   * @param {string} value
   */
  set(name, value) {
    const lower = String(name).toLowerCase();
    const at = this._indexOf(lower);
    if (at === -1) {
      this.append(name, value);
      return;
    }
    this._entries[at][1] = String(value);
    let write = at + 1;
    for (let read = at + 1; read < this._entries.length; read++) {
      if (this._entries[read][2] !== lower) {
        if (write !== read) this._entries[write] = this._entries[read];
        write++;
      }
    }
    this._entries.length = write;
  }

  /**
   * @param {string} name
   * @param {string} value
   */
  append(name, value) {
    const n = String(name);
    if (n === '') throw new HttpError(codes.HTTP_HEADER, 'header name must not be empty', { name });
    this._entries.push([n, String(value), n.toLowerCase()]);
  }

  /** @param {string} name */
  delete(name) {
    const lower = String(name).toLowerCase();
    let write = 0;
    for (let read = 0; read < this._entries.length; read++) {
      if (this._entries[read][2] !== lower) {
        if (write !== read) this._entries[write] = this._entries[read];
        write++;
      }
    }
    this._entries.length = write;
  }

  /**
   * Stable-sort fields according to `order` (`'*'` positions unnamed headers in arrival order).
   * @param {readonly string[]} order
   */
  reorder(order) {
    const { rank, fallback } = rankFor(order);
    this._entries.sort((a, b) => (rank.get(a[2]) ?? fallback) - (rank.get(b[2]) ?? fallback));
  }

  /** @returns {OrderedHeaders} */
  clone() {
    return new OrderedHeaders(this);
  }

  /** @returns {Array<[string, string]>} names as written, in order */
  entries() {
    return this._entries.map(([n, v]) => [n, v]);
  }

  /** @returns {Array<[string, string]>} lowercased names, for HTTP/2 (RFC 9113 s8.2.1) */
  lowercased() {
    return this._entries.map(([, v, l]) => [l, v]);
  }

  [Symbol.iterator]() {
    return this.entries()[Symbol.iterator]();
  }
}

/**
 * Recover caller header order and casing before `Request` normalises them away.
 * Returns null when the input was already a `Headers` or `Request` instance.
 *
 * @param {RequestInfo | URL} input
 * @param {RequestInit} [init]
 * @returns {Array<[string, string]> | null}
 */
export function callerHeaderOrder(input, init) {
  const raw = init?.headers ?? (input instanceof Request ? null : undefined);
  if (raw == null) return null;
  if (raw instanceof OrderedHeaders) return raw.entries();
  if (typeof Headers !== 'undefined' && raw instanceof Headers) return null;
  if (typeof raw === 'object' && typeof (/** @type {any} */ (raw)[Symbol.iterator]) === 'function') {
    /** @type {Array<[string, string]>} */
    const out = [];
    for (const [n, v] of /** @type {Iterable<[string, string]>} */ (raw)) {
      out.push([String(n), String(v)]);
    }
    return out;
  }
  if (typeof raw === 'object') return Object.entries(raw).map(([n, v]) => [n, String(v)]);
  return null;
}
