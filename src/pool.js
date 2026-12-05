// Per-Client HTTP/1.1 keep-alive connection pool.
// Invariant: a connection returns to the pool only after its body reaches its declared framed end.

import { TunnelFetchError, codes } from './errors.js';
import { quietClose, toHex } from './util/bytes.js';

/**
 * Inputs that determine whether two requests may share a connection.
 * @typedef {object} PoolKeyInput
 * @property {string} scheme URL protocol with colon ('http:' | 'https:')
 * @property {string} hostname
 * @property {number} port
 * @property {import('./proxy/index.js').ProxyConfig | null | undefined} proxy
 * @property {import('./trust/index.js').TrustConfig | null | undefined} trust
 * @property {import('./tls/connect.js').TlsOptions | null | undefined} tls
 */

/**
 * Compute the static `proxy|trust|tls` suffix shared by all requests on one Client.
 * @param {{ proxy: import('./proxy/index.js').ProxyConfig | null | undefined, trust: import('./trust/index.js').TrustConfig | null | undefined, tls: import('./tls/connect.js').TlsOptions | null | undefined }} input
 * @returns {string}
 */
export function poolKeySuffix({ proxy, trust, tls }) {
  let proxyPart = 'direct';
  if (proxy) {
    const auth =
      proxy.username || proxy.password
        ? `${proxy.username ?? ''}${proxy.password ? `:${hashString(proxy.password)}` : ''}@`
        : '';
    const pc =
      proxy.proxyConnection === undefined
        ? 'keep-alive'
        : proxy.proxyConnection === null
          ? 'null'
          : String(proxy.proxyConnection);
    proxyPart = `${proxy.protocol}://${auth}${proxy.hostname}:${proxy.port};pc=${pc}`;
  }
  const trustPart = trustFingerprint(trust);
  const tlsPart = tls && Object.keys(tls).length ? JSON.stringify(canonicalValue(tls)) : '-';
  return `${proxyPart}|${trustPart}|${tlsPart}`;
}

/**
 * Build the pool isolation key covering origin, proxy, trust policy, and TLS options.
 * @param {PoolKeyInput} input
 * @returns {string}
 */
export function poolKey({ scheme, hostname, port, proxy, trust, tls }) {
  return `${scheme}//${hostname}:${port}|${poolKeySuffix({ proxy, trust, tls })}`;
}

/**
 * Dual-seed FNV-1a 64-bit hex digest so proxy passwords never appear in plaintext inside pool keys.
 * @param {string} s
 * @returns {string}
 */
function hashString(s) {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    h1 = Math.imul(h1 ^ (c & 0xff), 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ ((c >>> 8) & 0xff) ^ (c & 0xff), 0x85ebca6b) >>> 0;
  }
  return `${h1.toString(16).padStart(8, '0')}${h2.toString(16).padStart(8, '0')}`;
}

function trustFingerprint(trust) {
  const mode = trust?.mode ?? 'system';
  const rev = `rev=${trust?.revocation ?? 'staple'}`;
  const pins = `pins=${[...(trust?.pins ?? [])].sort().join(',')}`;
  const anchors =
    trust?.anchors === undefined
      ? 'anchors=system'
      : `anchors=${(trust.anchors ?? []).length}:${anchorDigest(trust.anchors)}`;

  if (mode === 'none') return `none|${pins}`;
  if (mode === 'custom') return `custom:${customCounter(trust.verify)}`;
  if (mode === 'system') return `system|${rev}`;
  if (mode === 'anchors') return `anchors:${(trust.anchors ?? []).length}:${anchorDigest(trust.anchors)}|${rev}`;
  if (mode === 'pinned') return `pinned|${pins}|${anchors}|${rev}`;
  return `unknown:${mode}`;
}

const customIds = new WeakMap();
let customSeq = 0;
function customCounter(fn) {
  if (typeof fn !== 'function') return 'invalid';
  let id = customIds.get(fn);
  if (id === undefined) {
    id = ++customSeq;
    customIds.set(fn, id);
  }
  return id;
}

const anchorDigests = new WeakMap();

/** Order-sensitive full-byte digest of anchor material, memoised per array reference. */
function anchorDigest(anchors = []) {
  if (!anchors) return '0';
  const isObj = typeof anchors === 'object';
  const cached = isObj ? anchorDigests.get(anchors) : undefined;
  if (cached !== undefined) return cached;

  let h = 0x811c9dc5;
  const mix = (byte) => {
    h = Math.imul(h ^ byte, 0x01000193) >>> 0;
  };
  const mixBytes = (bytes) => {
    const len = bytes.byteLength;
    mix(len & 0xff);
    mix((len >>> 8) & 0xff);
    mix((len >>> 16) & 0xff);
    for (let i = 0; i < len; i++) mix(bytes[i]);
  };
  for (const a of anchors) {
    if (a == null) {
      mix(0);
    } else if (typeof a === 'string') {
      mix(1);
      const len = a.length;
      mix(len & 0xff);
      mix((len >>> 8) & 0xff);
      mix((len >>> 16) & 0xff);
      for (let i = 0; i < len; i++) mix(a.charCodeAt(i) & 0xff);
    } else {
      mix(2);
      const bytes =
        a instanceof Uint8Array
          ? a
          : ArrayBuffer.isView(a)
            ? new Uint8Array(a.buffer, a.byteOffset, a.byteLength)
            : (a.spkiDer ?? a.spki?.spkiDer ?? a.raw ?? null);
      if (bytes && typeof bytes.byteLength === 'number') {
        mixBytes(bytes);
      } else {
        mix(0);
      }
      if (a.subjectBytes instanceof Uint8Array) {
        mix(3);
        mixBytes(a.subjectBytes);
      }
    }
    mix(0xff);
  }
  const out = h.toString(16);
  if (isObj) anchorDigests.set(anchors, out);
  return out;
}

/** Recursively canonicalise nested TLS option objects and binary views for deterministic JSON. */
function canonicalValue(v) {
  if (v == null || typeof v !== 'object') return v;
  if (ArrayBuffer.isView(v)) {
    return { $b: toHex(new Uint8Array(v.buffer, v.byteOffset, v.byteLength)) };
  }
  if (Array.isArray(v)) return v.map(canonicalValue);
  return Object.entries(v)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, val]) => [k, canonicalValue(val)]);
}

/**
 * @typedef {import('./transport.js').Connection} PooledConnection
 */

/**
 * @typedef {object} PoolOptions
 * @property {number} [maxPerKey] idle connections kept per key, default 6
 * @property {number} [maxTotal] idle connections kept across all keys, default 24
 */

/**
 * Running counters, never reset.
 * @typedef {object} PoolStats
 * @property {number} hits
 * @property {number} misses
 * @property {number} released
 * @property {number} discarded
 * @property {number} evicted
 */

export class ConnectionPool {
  /**
   * @param {PoolOptions} [opts]
   */
  constructor({ maxPerKey = 6, maxTotal = 24 } = {}) {
    /** @private @type {Map<string, Array<{ conn: PooledConnection }>>} */
    this._idle = new Map();
    /** @private */
    this._total = 0;
    /** @private */
    this._maxPerKey = maxPerKey;
    /** @private */
    this._maxTotal = maxTotal;
    /** @private */
    this._closed = false;
    /** @type {PoolStats} */
    this.stats = { hits: 0, misses: 0, released: 0, discarded: 0, evicted: 0 };
  }

  get idleCount() {
    return this._total;
  }

  /**
   * Take an idle connection for `key` (MRU first), or null.
   * @param {string} key
   * @returns {PooledConnection | null}
   */
  take(key) {
    this._assertOpen();
    const list = this._idle.get(key);
    if (!list || list.length === 0) {
      this.stats.misses++;
      return null;
    }
    const entry = list.pop();
    if (list.length === 0) this._idle.delete(key);
    this._total--;
    this.stats.hits++;
    return entry.conn;
  }

  /**
   * Offer a connection back. Callers must have proven the body reached its declared framed end.
   * Evicts the oldest idle entry per-key or globally (across all keys) before accepting the newest.
   * @param {string} key
   * @param {PooledConnection} conn
   * @param {boolean} eligible
   * @returns {boolean} whether the connection was retained
   */
  release(key, conn, eligible) {
    if (this._closed || !eligible || this._maxPerKey <= 0 || this._maxTotal <= 0) {
      this.stats.discarded++;
      void quietClose(conn);
      return false;
    }
    let list = this._idle.get(key);
    if (list && list.length >= this._maxPerKey) {
      const victim = list.shift();
      this._total--;
      this.stats.evicted++;
      void quietClose(victim.conn);
      if (list.length === 0) {
        this._idle.delete(key);
        list = undefined;
      }
    }
    if (this._total >= this._maxTotal) {
      for (const [oldKey, oldList] of this._idle) {
        if (oldList.length === 0) {
          this._idle.delete(oldKey);
          continue;
        }
        const victim = oldList.shift();
        if (oldList.length === 0) {
          this._idle.delete(oldKey);
          if (oldKey === key) list = undefined;
        }
        this._total--;
        this.stats.evicted++;
        void quietClose(victim.conn);
        break;
      }
    }
    if (!list) {
      list = [];
      this._idle.set(key, list);
    }
    list.push({ conn });
    this._total++;
    this.stats.released++;
    return true;
  }

  /**
   * Close and forget one connection that must not be reused.
   * @param {PooledConnection} conn
   * @returns {Promise<void>}
   */
  discard(conn) {
    this.stats.discarded++;
    return quietClose(conn);
  }

  /**
   * Close all idle connections and mark the pool closed.
   * @returns {Promise<void>}
   */
  async closeAll() {
    this._closed = true;
    const all = [];
    for (const list of this._idle.values()) for (const e of list) all.push(e.conn);
    this._idle.clear();
    this._total = 0;
    await Promise.all(all.map(quietClose));
  }

  /** @private */
  _assertOpen() {
    if (this._closed) {
      throw new TunnelFetchError(codes.POOL_CLOSED, 'the connection pool has been closed');
    }
  }
}
