// Fetch-shaped HTTP client over raw TCP, userland TLS, HTTP/1.1, and HTTP/2.

import { ConfigError, HttpError, TunnelFetchError, codes } from './errors.js';
import {
  ByteReader,
  ByteWriter,
  UnexpectedEofError,
  concat,
  deferred,
  quietClose,
} from './util/bytes.js';
import { serializeRequestHead } from './http1/request.js';
import { bodyFraming, readResponseBody, readResponseHead } from './http1/response.js';
import { acceptEncodingFor, decodeBody } from './client/decode.js';
import { OrderedHeaders, CURL_HEADER_ORDER, callerHeaderOrder } from './client/header-order.js';
import { applyProfile } from './profiles.js';
import { CookieJar } from './client/cookies.js';
import { DEFAULT_MAX_REDIRECTS, nextRequest, shouldRedirect } from './client/redirect.js';
import { ConnectionPool, poolKeySuffix } from './pool.js';
import { TicketStore } from './tls/tickets.js';
import { DeadlineController } from './util/deadline.js';
import { nativeFetchCanServe, openConnection, targetFromUrl } from './transport.js';
import { parseProxy } from './proxy/index.js';
import { Http2Connection, Http2Retryable } from './http2/connection.js';
import { ALPN_H2, ALPN_HTTP11 } from './http2/constants.js';

/** Status codes whose Response may not carry a body per the Fetch spec. */
const NULL_BODY_STATUS = new Set([101, 204, 205, 304]);

/** RFC 9110 s9.2.2 idempotent methods eligible for automatic stale-socket retry. */
const IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE', 'PUT', 'DELETE']);

const H2_FORBIDDEN_HEADERS = [
  'connection',
  'keep-alive',
  'proxy-connection',
  'transfer-encoding',
  'upgrade',
  'host',
];

/** Default fail-closed body cap (32 MiB), enforced on both wire and decoded bytes. */
const DEFAULT_MAX_BODY_BYTES = 32 * 1024 * 1024;

/**
 * Fetch-compatible function signature.
 * @typedef {(input: RequestInfo | URL, init?: RequestInit) => Promise<Response>} FetchLike
 */

/**
 * Connection provenance attached to each Response under `response.tunnelfetch`.
 * @typedef {object} ResponseDetail
 * @property {string} url
 * @property {boolean} proxied
 * @property {string | null} proxy proxy used, credentials omitted
 * @property {import('./tls/connect.js').TlsSessionInfo | null} tls null for cleartext
 * @property {'1.0' | '1.1' | '2'} httpVersion
 * @property {'none' | 'content-length' | 'chunked' | 'until-close' | 'h2'} framing
 */

/**
 * Fail-closed buffering limits.
 * @typedef {object} Limits
 * @property {number} [maxHeaderBytes] response head limit, default 65536
 * @property {number} [maxProxyReplyBytes] proxy CONNECT reply head limit, default 32768
 */

/**
 * Live client observability snapshot.
 * @typedef {object} ClientStats
 * @property {import('./pool.js').PoolStats & { idle: number }} pool
 * @property {{ active: number, draining: number, coalesced: number }} h2
 * @property {{ cached: number, offered: number, stored: number }} tickets
 * @property {number} retries
 */

/**
 * @typedef {object} ClientOptions
 * @property {import('./proxy/index.js').ConnectFn} [connect] raw-TCP socket factory
 * @property {string | import('./proxy/index.js').ProxyConfig | null} [proxy] proxy URL or config
 * @property {import('./trust/index.js').TrustConfig} [trust] certificate verification policy
 * @property {import('./tls/connect.js').TlsOptions} [tls] TLS handshake options
 * @property {import('./util/deadline.js').DeadlineOptions} [timeouts] phase, idle, and total deadlines
 * @property {boolean} [cookies] enable a per-Client cookie jar
 * @property {import('./client/cookies.js').CookieJar} [jar] explicit cookie jar instance
 * @property {import('./tls/tickets.js').TicketStore} [tickets] shared TLS 1.3 session ticket store (safe across Worker invocations)
 * @property {number} [maxRedirects] default 20
 * @property {number} [maxBodyBytes] wire and decoded body cap, default 32 MiB (Infinity opts out)
 * @property {boolean | 'passthrough'} [decompress] default true; false disables, 'passthrough' relays coded bytes
 * @property {Record<string, import('./client/decode.js').BodyDecoder>} [decoders] extra streaming decoders
 * @property {{ chacha20?: import('./tls/aead.js').AeadOptions['impl'] }} [ciphers] injected AEAD implementations
 * @property {{ x25519mlkem768?: import('./tls/hybrid.js').MlKem768 }} [groups] injected key-exchange implementations
 * @property {boolean} [keepAlive] default true
 * @property {import('./profiles.js').FingerprintProfile} [profile] coherent TLS/HTTP/2/header fingerprint profile
 * @property {readonly string[]} [headerOrder] lowercased header order with optional `'*'` marker
 * @property {string[]} [http2PseudoHeaderOrder] HTTP/2 pseudo-header order
 * @property {Record<string, 'incremental' | 'without' | 'never'>} [http2HpackIndexing] per-field HPACK indexing policy
 * @property {Array<[number, number]>} [http2Settings] HTTP/2 SETTINGS flight as [id, value] pairs
 * @property {number} [http2ConnectionWindow] HTTP/2 connection-level receive window size
 * @property {{ exclusive?: boolean, streamDependency?: number, weight?: number }} [http2HeadersPriority] HTTP/2 request HEADERS priority metadata
 * @property {boolean} [http2] offer HTTP/2 via ALPN, default true
 * @property {boolean} [forceTunnel] never delegate to platform fetch
 * @property {FetchLike} [nativeFetch] delegation target, default globalThis.fetch
 * @property {import('./pool.js').PoolOptions} [pool] HTTP/1.1 connection pool sizing
 * @property {Limits} [limits]
 * @property {import('./tls/connect.js').TlsDeps} [deps] injectable randomness and keygen
 * @property {AbortSignal} [signal] aborts every request made by this Client
 * @property {number} [now] epoch ms override for certificate validity and tickets
 */

export class Client {
  /**
   * @param {ClientOptions} [options]
   */
  constructor(options = {}) {
    this.options = snapshotOptions(applyProfile(options));
    /** @private */
    this._proxy = parseProxy(this.options.proxy ?? null);
    /** @private */
    this._trust = this.options.trust ?? { mode: 'system' };
    /** @private */
    this._tls = this.options.tls ?? {};
    /** @private */
    this._poolSuffix = poolKeySuffix({
      proxy: this._proxy,
      trust: this._trust,
      tls: this._tls,
    });
    // Eagerly validate caller decoders and precompute Accept-Encoding once.
    /** @private */
    this._acceptEncoding = acceptEncodingFor(this.options.decoders);
    /** @private */
    this._native = nativeFetchCanServe({
      proxy: this._proxy,
      trust: this._trust,
      tls: this._tls,
      forceTunnel: this.options.forceTunnel,
      cookies: this.options.cookies,
      jar: this.options.jar,
      timeouts: this.options.timeouts,
      maxBodyBytes: this.options.maxBodyBytes,
      decoders: this.options.decoders,
      decompress: this.options.decompress,
      headerOrder: this.options.headerOrder,
      profileHeaders: this.options.profileHeaders,
      http2: this.options.http2,
      signal: this.options.signal,
    });
    /** @private */
    this._deps = tlsDeps(this.options);

    this.pool = new ConnectionPool(options.pool);
    /** @private @type {Map<string, Http2Connection>} */
    this._h2 = new Map();
    /** @private @type {Set<Http2Connection>} */
    this._h2conns = new Set();
    /** @private @type {Set<Http2Connection>} */
    this._h2Draining = new Set();
    /** @private @type {Map<string, Promise<Http2Connection | null>>} */
    this._h2Pending = new Map();
    /** @private */
    this._h2Coalesced = 0;
    /** @private */
    this._retries = 0;
    /** @private */
    this._ticketOffered = 0;
    /** @private */
    this._ticketStored = 0;

    this.jar = options.cookies ? (options.jar ?? new CookieJar()) : (options.jar ?? null);
    /** @private */
    this._ownsTickets = !(options.tickets instanceof TicketStore);
    this.tickets =
      options.tickets instanceof TicketStore
        ? options.tickets
        : new TicketStore(typeof options.now === 'number' ? { now: () => options.now } : {});
    /** @private */
    this._closed = false;
    /** @private @type {Set<Promise<void>>} */
    this._inflight = new Set();
    /** @private @type {Set<DeadlineController>} */
    this._deadlines = new Set();
    this.fetch = this.fetch.bind(this);
  }

  /**
   * Live observability counters for pool, HTTP/2 connections, resumption tickets, and retries.
   * @returns {ClientStats}
   */
  get stats() {
    return {
      pool: { ...this.pool.stats, idle: this.pool.idleCount },
      h2: {
        active: this._h2.size,
        draining: this._h2Draining.size,
        coalesced: this._h2Coalesced,
      },
      tickets: {
        cached: this.tickets.size,
        offered: this._ticketOffered,
        stored: this._ticketStored,
      },
      retries: this._retries,
    };
  }

  /**
   * @param {RequestInfo | URL} input
   * @param {RequestInit} [init]
   * @returns {Promise<Response & { tunnelfetch?: ResponseDetail }>}
   */
  async fetch(input, init) {
    if (this._closed) {
      throw new TunnelFetchError(codes.POOL_CLOSED, 'this Client has been closed');
    }
    return performFetch(this, input, init);
  }

  /** Resolve once every active response body handed out by this Client has settled. */
  async idle() {
    while (this._inflight.size) await Promise.all([...this._inflight]);
  }

  /** Close all pooled sockets, shared HTTP/2 connections, active timers, and owned tickets. */
  async close() {
    this._closed = true;
    if (this._ownsTickets) this.tickets.clear();
    for (const d of this._deadlines) d.dispose();
    this._deadlines.clear();
    const h2 = [...this._h2conns];
    this._h2.clear();
    this._h2conns.clear();
    this._h2Draining.clear();
    this._h2Pending.clear();
    await Promise.all([this.pool.closeAll(), ...h2.map(quietClose)]);
  }
}

if (typeof Symbol.asyncDispose === 'symbol') {
  /** @type {any} */ (Client.prototype)[Symbol.asyncDispose] = function asyncDispose() {
    return this.close();
  };
}

/**
 * Standalone fetch bound to one configuration (creates and closes a Client per call).
 * @param {ClientOptions} [options]
 * @returns {FetchLike}
 */
export function createFetch(options = {}) {
  return async function tunnelFetch(input, init) {
    const client = new Client(options);
    let response;
    try {
      response = await client.fetch(input, init);
    } catch (err) {
      await client.close();
      throw err;
    }
    void client.idle().then(() => client.close().catch(() => {}));
    return response;
  };
}

/**
 * Replace `globalThis.fetch` and return an idempotent uninstall function.
 * Pass `{ pooled: true }` to reuse one shared `Client` until uninstalled.
 *
 * @param {ClientOptions & { pooled?: boolean }} [options]
 * @returns {() => void}
 */
export function install(options = {}) {
  const previous = globalThis.fetch;
  /** @type {Client | null} */
  let sharedClient = null;
  let replacement;
  if (options.pooled) {
    const { pooled: _pooled, ...clientOpts } = options;
    sharedClient = new Client(clientOpts);
    replacement = sharedClient.fetch;
  } else {
    replacement = createFetch(options);
  }
  globalThis.fetch = replacement;
  let undone = false;
  return function uninstall() {
    if (undone) return;
    undone = true;
    if (globalThis.fetch === replacement) globalThis.fetch = previous;
    if (sharedClient) void sharedClient.close().catch(() => {});
  };
}

// ------------------------------------------------------------------ request loop

/**
 * Combine Client-wide and per-request AbortSignals when both are supplied.
 * @param {AbortSignal | undefined} clientSignal
 * @param {AbortSignal | null | undefined} reqSignal
 * @returns {AbortSignal | undefined}
 */
function composeSignal(clientSignal, reqSignal) {
  if (!clientSignal) return reqSignal ?? undefined;
  if (!reqSignal) return clientSignal;
  if (typeof AbortSignal.any === 'function') return AbortSignal.any([clientSignal, reqSignal]);
  const ac = new AbortController();
  const onAbort = (src) => () => ac.abort(src.reason);
  if (clientSignal.aborted) {
    ac.abort(clientSignal.reason);
    return ac.signal;
  }
  if (reqSignal.aborted) {
    ac.abort(reqSignal.reason);
    return ac.signal;
  }
  clientSignal.addEventListener('abort', onAbort(clientSignal), { once: true });
  reqSignal.addEventListener('abort', onAbort(reqSignal), { once: true });
  return ac.signal;
}

async function performFetch(client, input, init) {
  const o = client.options;
  const callerOrder = callerHeaderOrder(input, init);
  const request = new Request(input, init);
  const reqSignal = init?.signal ?? (input instanceof Request ? input.signal : null);
  const signal = composeSignal(o.signal, reqSignal);
  const redirectMode = init?.redirect ?? request.redirect ?? 'follow';
  const maxRedirects = o.maxRedirects ?? DEFAULT_MAX_REDIRECTS;

  if (signal?.aborted) throw signal.reason ?? new Error('aborted by caller');

  let body = null;
  if (request.body) {
    body = new Uint8Array(await request.arrayBuffer());
  }

  let current = {
    url: new URL(request.url),
    method: request.method,
    headers: new OrderedHeaders(callerOrder ?? request.headers),
    body,
  };
  const history = [];

  for (let hop = 0; ; hop++) {
    const response = await exchange(client, current, { hop, signal });

    if (redirectMode !== 'follow' || !shouldRedirect(response.status, current.method)) {
      if (redirectMode === 'error' && shouldRedirect(response.status, current.method)) {
        await response.body?.cancel?.().catch(() => {});
        throw new HttpError(
          codes.REDIRECT_DISALLOWED,
          `redirect mode is "error" but the server answered ${response.status}`,
          { status: response.status },
        );
      }
      return finish(response, current.url, history.length > 0);
    }

    let next;
    try {
      next = nextRequest(current, response, { maxRedirects, history });
    } catch (err) {
      await response.body?.cancel?.().catch(() => {});
      throw err;
    }
    await response.body?.cancel?.().catch(() => {});
    current = next;
  }
}

function finish(response, url, redirected) {
  Object.defineProperty(response, 'url', { value: url.href, configurable: true });
  Object.defineProperty(response, 'redirected', { value: redirected, configurable: true });
  return response;
}

// ------------------------------------------------------------------ one exchange

async function exchange(client, current, { signal }) {
  const o = client.options;

  if (client._native.ok) {
    const fetchImpl = o.nativeFetch ?? globalThis.fetch;
    if (typeof fetchImpl === 'function') {
      return fetchImpl(current.url.href, {
        method: current.method,
        headers: current.headers,
        body: current.body ?? undefined,
        redirect: 'manual',
        ...(signal ? { signal } : {}),
      });
    }
  } else if (typeof o.connect !== 'function') {
    throw new ConfigError(
      codes.CONFIG_UNSATISFIABLE,
      `this request cannot use the platform's fetch (${client._native.reason}) and no connect function ` +
        'was configured. Supply `connect`: the raw-TCP socket factory of the host runtime, ' +
        'which must return { readable, writable, opened?, close? }. The README names the exact ' +
        'import for each supported runtime.',
      { reason: client._native.reason },
    );
  }

  const target = targetFromUrl(current.url);
  const key = `${current.url.protocol}//${target.hostname}:${target.port}|${client._poolSuffix}`;

  // 1. Existing shared HTTP/2 connection.
  const shared = client._h2.get(key);
  if (shared && shared.canDispatch()) {
    const deadlines = startDeadline(client, signal);
    try {
      return await sendAndReceiveH2(client, shared, current, { deadlines });
    } catch (err) {
      releaseDeadline(client, deadlines);
      if (!(err instanceof Http2Retryable)) throw err;
      client._retries++;
    }
  }

  // 2. Coalesce onto an in-flight cold HTTP/2 dial for the same key.
  const pendingDial = client._h2Pending.get(key);
  if (pendingDial) {
    const deadlines = startDeadline(client, signal);
    let h2;
    try {
      h2 = await deadlines.race(pendingDial);
    } catch (err) {
      releaseDeadline(client, deadlines);
      throw err;
    }
    if (h2 && h2.canDispatch()) {
      client._h2Coalesced++;
      try {
        return await sendAndReceiveH2(client, h2, current, { deadlines });
      } catch (err) {
        releaseDeadline(client, deadlines);
        if (!(err instanceof Http2Retryable)) throw err;
        client._retries++;
      }
    } else {
      releaseDeadline(client, deadlines);
    }
  }

  // 3. Pooled HTTP/1.1 connection (exclusive checkout).
  const pooled = client.pool.take(key);
  if (pooled) {
    const deadlines = startDeadline(client, signal);
    try {
      return await sendAndReceive(client, pooled, current, { key, deadlines });
    } catch (err) {
      await client.pool.discard(pooled);
      if (IDEMPOTENT_METHODS.has(current.method) && serverNeverSawIt(err)) {
        deadlines.endPhase();
        client._retries++;
        let fresh;
        try {
          fresh = await openConnection({
            url: current.url,
            connect: o.connect,
            proxy: client._proxy,
            trust: client._trust,
            tls: client._tls,
            alpn: [ALPN_HTTP11],
            resumption: resumptionFor(client, key),
            deps: client._deps,
            deadlines,
            limits: o.limits ?? {},
            now: o.now,
          });
          return await sendAndReceive(client, fresh, current, { key, deadlines });
        } catch (retryErr) {
          releaseDeadline(client, deadlines);
          if (fresh) await client.pool.discard(fresh);
          throw retryErr;
        }
      }
      releaseDeadline(client, deadlines);
      throw err;
    }
  }

  // 4. Fresh connection (ALPN selects HTTP/2 or HTTP/1.1).
  return openFreshAndSend(client, current, { key, signal });
}

async function openFreshAndSend(client, current, { key, signal }) {
  const o = client.options;
  const deadlines = startDeadline(client, signal);
  const alpn = client._tls.alpn ?? (o.http2 === false ? [ALPN_HTTP11] : [ALPN_H2, ALPN_HTTP11]);
  const mayH2 = current.url.protocol === 'https:' && alpn.includes(ALPN_H2);

  let pending = null;
  if (mayH2 && !client._h2Pending.has(key)) {
    pending = deferred();
    client._h2Pending.set(key, pending.promise);
  }
  const releasePending = (h2Conn) => {
    if (!pending) return;
    const p = pending;
    pending = null;
    if (client._h2Pending.get(key) === p.promise) client._h2Pending.delete(key);
    p.resolve(h2Conn);
  };

  let conn;
  let isH2 = false;
  try {
    conn = await openConnection({
      url: current.url,
      connect: o.connect,
      proxy: client._proxy,
      trust: client._trust,
      tls: client._tls,
      alpn,
      resumption: resumptionFor(client, key),
      deps: client._deps,
      deadlines,
      limits: o.limits ?? {},
      now: o.now,
    });
    if (client._closed) {
      releasePending(null);
      await quietClose(conn);
      throw new TunnelFetchError(codes.POOL_CLOSED, 'this Client has been closed');
    }
    if (conn.info.tls?.alpnProtocol === ALPN_H2) {
      isH2 = true;
      const h2 = registerHttp2(client, key, conn);
      releasePending(h2);
      return await sendAndReceiveH2(client, h2, current, { deadlines });
    }
    releasePending(null);
    return await sendAndReceive(client, conn, current, { key, deadlines });
  } catch (err) {
    releasePending(null);
    releaseDeadline(client, deadlines);
    if (conn && !isH2) await client.pool.discard(conn);
    throw err;
  }
}

function resumptionFor(client, key) {
  if (client._trust.revocation === 'require-staple') return undefined;
  const offer = client.tickets.take(key);
  if (offer) client._ticketOffered++;
  return {
    offer,
    onTicket: (t) => {
      if (!client._closed && client.tickets.put(key, t)) client._ticketStored++;
    },
  };
}

function registerHttp2(client, key, conn) {
  const o = client.options;
  const transport = conn.record
    ? { record: conn.record, close: conn.close }
    : { readable: conn.readable, writable: conn.writable, close: conn.close };
  const h2 = new Http2Connection(
    transport,
    {
      info: conn.info,
      ...(o.http2Settings ? { settings: o.http2Settings } : {}),
      ...(o.http2ConnectionWindow ? { connectionWindow: o.http2ConnectionWindow } : {}),
      ...(o.http2PseudoHeaderOrder ? { pseudoHeaderOrder: o.http2PseudoHeaderOrder } : {}),
      ...(o.http2HpackIndexing ? { hpackIndexing: o.http2HpackIndexing } : {}),
      ...(o.http2HeadersPriority ? { headersPriority: o.http2HeadersPriority } : {}),
      onDrain: () => {
        if (client._h2.get(key) === h2) client._h2.delete(key);
        if (client._h2conns.has(h2)) client._h2Draining.add(h2);
      },
      onClose: () => {
        client._h2conns.delete(h2);
        client._h2Draining.delete(h2);
        if (client._h2.get(key) === h2) client._h2.delete(key);
      },
    },
  );
  client._h2conns.add(h2);
  client._h2.set(key, h2);
  return h2;
}

/**
 * Snapshot and freeze security-relevant configuration so post-construction mutation cannot
 * drift from pool keys or trust policies.
 * @param {ClientOptions} options
 * @returns {Readonly<ClientOptions>}
 */
function snapshotOptions(options) {
  const o = { ...options };
  if (o.trust && typeof o.trust === 'object') o.trust = deepCopyConfig(o.trust);
  if (o.tls && typeof o.tls === 'object') o.tls = deepCopyConfig(o.tls);
  if (o.timeouts && typeof o.timeouts === 'object') o.timeouts = Object.freeze({ ...o.timeouts });
  return Object.freeze(o);
}

/**
 * @template T
 * @param {T} value
 * @param {number} [depth]
 * @returns {T}
 */
function deepCopyConfig(value, depth = 0) {
  if (depth > 8) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      'trust or tls configuration nests more than 8 levels deep; refusing to copy it',
    );
  }
  if (ArrayBuffer.isView(value)) {
    const Ctor = /** @type {any} */ (value.constructor);
    return new Ctor(value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength));
  }
  if (Array.isArray(value)) {
    return Object.freeze(value.map((v) => deepCopyConfig(v, depth + 1)));
  }
  if (value && typeof value === 'object') {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) return value;
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = deepCopyConfig(v, depth + 1);
    return Object.freeze(out);
  }
  return value;
}

function startDeadline(client, signal) {
  const deadlines = new DeadlineController(client.options.timeouts ?? {}, { signal });
  client._deadlines.add(deadlines);
  return deadlines;
}

function releaseDeadline(client, deadlines) {
  client._deadlines.delete(deadlines);
  deadlines.dispose();
}

function trackBody(client, completed) {
  const settled = completed.then(
    () => {},
    () => {},
  );
  client._inflight.add(settled);
  settled.then(() => client._inflight.delete(settled));
}

function serverNeverSawIt(err) {
  if (err instanceof UnexpectedEofError) return err.detail?.got === 0;
  return err instanceof TunnelFetchError && err.code === codes.TLS_TRUNCATED && err.detail?.got === 0;
}

/**
 * @param {Readonly<ClientOptions>} o
 * @returns {import('./tls/connect.js').TlsDeps}
 */
function tlsDeps(o) {
  const deps = { ...(o.deps ?? {}) };
  if (o.ciphers) deps.aead = o.ciphers;
  if (o.groups) deps.kem = o.groups;
  return deps;
}

// ------------------------------------------------------------------ HTTP/1.1 exchange

async function sendAndReceive(client, conn, current, { key, deadlines }) {
  const o = client.options;
  const target = targetFromUrl(current.url);
  const { headers } = buildRequestHeaders(client, current, target, false);

  const head = serializeRequestHead({
    method: current.method,
    target: requestTarget(current.url),
    headers,
  });

  const payload = current.body ? concat([head, current.body]) : head;
  if (conn.record) {
    await conn.record.writeAppData(payload);
  } else {
    const writer = new ByteWriter(conn.writable);
    try {
      await writer.write(payload);
    } finally {
      writer.releaseLock();
    }
  }

  deadlines.beginPhase('headers');
  const reader =
    conn._reader ??
    (conn.record
      ? new ByteReader({ pull: () => conn.record.readAppData() })
      : new ByteReader(conn.readable));
  conn._reader = reader;

  let headInfo;
  try {
    headInfo = await deadlines.race(
      readResponseHead(reader, { maxHeaderBytes: o.limits?.maxHeaderBytes }),
    );
  } finally {
    deadlines.endPhase();
  }

  const framing = bodyFraming({
    status: headInfo.status,
    method: current.method,
    headers: headInfo.headers,
  });

  if (client.jar && headInfo.setCookie?.length) {
    client.jar.setFromResponse(current.url, headInfo.setCookie);
  }

  const raw = readResponseBody(reader, framing, {
    maxBytes: o.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES,
    deadlines: framing.kind === 'none' ? null : deadlines,
  });

  trackBody(client, raw.completed);
  raw.completed.then(
    (ok) => {
      releaseDeadline(client, deadlines);
      client.pool.release(key, conn, ok && framing.keepAliveEligible && wantsKeepAlive(headInfo));
    },
    () => {
      releaseDeadline(client, deadlines);
      void client.pool.discard(conn);
    },
  );

  if (framing.kind !== 'none') deadlines.beginIdle();
  const wireLen = framing.kind === 'content-length' ? framing.length : null;
  let decoded;
  try {
    decoded = decodeResponseBody(raw, headInfo.headers, o, wireLen);
  } catch (err) {
    void raw.cancel(err).catch(() => {});
    throw err;
  }
  return buildResponse(headInfo, decoded, framing, conn, o.decompress === 'passthrough');
}

// ------------------------------------------------------------------ HTTP/2 exchange

async function sendAndReceiveH2(client, h2, current, { deadlines }) {
  const o = client.options;
  const target = targetFromUrl(current.url);
  const { authority, headers } = buildRequestHeaders(client, current, target, true);

  deadlines.beginPhase('headers');
  let head;
  try {
    head = await deadlines.race(
      h2.request({
        method: current.method,
        scheme: current.url.protocol === 'https:' ? 'https' : 'http',
        authority,
        path: requestTarget(current.url) || '/',
        headers,
        body: current.body ?? null,
        signal: deadlines.signal,
        maxBodyBytes: o.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES,
        deadlines,
      }),
    );
  } finally {
    deadlines.endPhase();
  }

  if (client.jar && head.setCookie?.length) {
    client.jar.setFromResponse(current.url, head.setCookie);
  }

  const raw = head.body;
  trackBody(client, raw.completed);
  raw.completed.then(
    () => releaseDeadline(client, deadlines),
    () => releaseDeadline(client, deadlines),
  );

  deadlines.beginIdle();
  const clRaw = head.headers.get('content-length');
  const wireLen = clRaw !== null && /^\d+$/.test(clRaw.trim()) ? Number(clRaw.trim()) : null;
  let decoded;
  try {
    decoded = decodeResponseBody(raw, head.headers, o, wireLen);
  } catch (err) {
    void raw.cancel(err).catch(() => {});
    throw err;
  }
  const framing = { kind: 'h2', keepAliveEligible: false };
  return buildResponse(head, decoded, framing, h2, o.decompress === 'passthrough');
}

// ------------------------------------------------------------------ shared header & response builders

function buildRequestHeaders(client, current, target, isH2) {
  const o = client.options;
  const headers =
    current.headers instanceof OrderedHeaders
      ? current.headers.clone()
      : new OrderedHeaders(current.headers);
  const defaultPort = current.url.protocol === 'https:' ? 443 : 80;
  const authority =
    target.port === defaultPort ? current.url.hostname : `${current.url.hostname}:${target.port}`;

  for (const [name, value] of o.profileHeaders ?? []) {
    if (o.decompress === false && name.toLowerCase() === 'accept-encoding') continue;
    if (!headers.has(name)) headers.set(name, value);
  }
  if (!headers.has('accept')) headers.set('accept', '*/*');
  if (!headers.has('accept-encoding') && o.decompress !== false) {
    headers.set('accept-encoding', client._acceptEncoding);
  }
  if (client.jar) {
    const cookie = client.jar.headerFor(current.url);
    if (cookie) {
      const existing = headers.get('cookie');
      headers.set('cookie', existing ? `${existing}; ${cookie}` : cookie);
    }
  }

  if (isH2) {
    for (const name of H2_FORBIDDEN_HEADERS) headers.delete(name);
  } else {
    headers.set('connection', o.keepAlive === false ? 'close' : 'keep-alive');
    headers.delete('transfer-encoding');
    headers.set('Host', authority);
  }

  if (current.body) headers.set('content-length', String(current.body.byteLength));
  else if (['POST', 'PUT', 'PATCH'].includes(current.method)) headers.set('content-length', '0');
  else headers.delete('content-length');

  headers.reorder(o.headerOrder ?? CURL_HEADER_ORDER);
  return { authority, headers: isH2 ? headers.lowercased() : headers.entries() };
}

function wantsKeepAlive(headInfo) {
  const connection = (headInfo.headers.get('connection') ?? '').toLowerCase();
  if (connection.split(',').some((t) => t.trim() === 'close')) return false;
  if (headInfo.httpVersion === '1.0') {
    return connection.split(',').some((t) => t.trim() === 'keep-alive');
  }
  return true;
}

function decodeResponseBody(body, headers, options, wireLen = null) {
  if (options.decompress === false || options.decompress === 'passthrough') return body;
  const encoding = headers.get('content-encoding');
  if (!encoding) return body;
  return decodeBody(
    body,
    encoding,
    options.decoders ?? null,
    options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES,
    wireLen,
  );
}

function buildResponse(headInfo, body, framing, conn, coded = false) {
  const headers = new Headers();
  for (const [k, v] of headInfo.headers) {
    if (k === 'set-cookie') continue;
    headers.append(k, v);
  }
  for (const c of headInfo.setCookie ?? []) headers.append('set-cookie', c);
  if (headers.has('content-encoding') && !coded) {
    headers.delete('content-length');
  }

  const useNullBody = NULL_BODY_STATUS.has(headInfo.status) || framing.kind === 'none';
  if (useNullBody && body) {
    void body.cancel?.().catch(() => {});
  }
  const response = new Response(useNullBody ? null : body, {
    status: headInfo.status,
    statusText: headInfo.statusText,
    headers,
  });
  Object.defineProperty(response, 'tunnelfetch', {
    value: Object.freeze({ ...conn.info, httpVersion: headInfo.httpVersion, framing: framing.kind }),
    configurable: true,
  });
  return response;
}

function requestTarget(url) {
  return `${url.pathname}${url.search}`;
}

export { CookieJar, ConnectionPool };
