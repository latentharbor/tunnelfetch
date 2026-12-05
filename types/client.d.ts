/**
 * Standalone fetch bound to one configuration (creates and closes a Client per call).
 * @param {ClientOptions} [options]
 * @returns {FetchLike}
 */
export function createFetch(options?: ClientOptions): FetchLike;
/**
 * Replace `globalThis.fetch` and return an idempotent uninstall function.
 * Pass `{ pooled: true }` to reuse one shared `Client` until uninstalled.
 *
 * @param {ClientOptions & { pooled?: boolean }} [options]
 * @returns {() => void}
 */
export function install(options?: ClientOptions & {
    pooled?: boolean;
}): () => void;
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
    constructor(options?: ClientOptions);
    options: Readonly<ClientOptions>;
    /** @private */
    private _proxy;
    /** @private */
    private _trust;
    /** @private */
    private _tls;
    /** @private */
    private _poolSuffix;
    /** @private */
    private _acceptEncoding;
    /** @private */
    private _native;
    /** @private */
    private _deps;
    pool: ConnectionPool;
    /** @private @type {Map<string, Http2Connection>} */
    private _h2;
    /** @private @type {Set<Http2Connection>} */
    private _h2conns;
    /** @private @type {Set<Http2Connection>} */
    private _h2Draining;
    /** @private @type {Map<string, Promise<Http2Connection | null>>} */
    private _h2Pending;
    /** @private */
    private _h2Coalesced;
    /** @private */
    private _retries;
    /** @private */
    private _ticketOffered;
    /** @private */
    private _ticketStored;
    jar: CookieJar | null;
    /** @private */
    private _ownsTickets;
    tickets: TicketStore;
    /** @private */
    private _closed;
    /** @private @type {Set<Promise<void>>} */
    private _inflight;
    /** @private @type {Set<DeadlineController>} */
    private _deadlines;
    /**
     * @param {RequestInfo | URL} input
     * @param {RequestInit} [init]
     * @returns {Promise<Response & { tunnelfetch?: ResponseDetail }>}
     */
    fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response & {
        tunnelfetch?: ResponseDetail;
    }>;
    /**
     * Live observability counters for pool, HTTP/2 connections, resumption tickets, and retries.
     * @returns {ClientStats}
     */
    get stats(): ClientStats;
    /** Resolve once every active response body handed out by this Client has settled. */
    idle(): Promise<void>;
    /** Close all pooled sockets, shared HTTP/2 connections, active timers, and owned tickets. */
    close(): Promise<void>;
}
/**
 * Fetch-compatible function signature.
 */
export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
/**
 * Connection provenance attached to each Response under `response.tunnelfetch`.
 */
export type ResponseDetail = {
    url: string;
    proxied: boolean;
    /**
     * proxy used, credentials omitted
     */
    proxy: string | null;
    /**
     * null for cleartext
     */
    tls: import("./tls/connect.js").TlsSessionInfo | null;
    httpVersion: "1.0" | "1.1" | "2";
    framing: "none" | "content-length" | "chunked" | "until-close" | "h2";
};
/**
 * Fail-closed buffering limits.
 */
export type Limits = {
    /**
     * response head limit, default 65536
     */
    maxHeaderBytes?: number | undefined;
    /**
     * proxy CONNECT reply head limit, default 32768
     */
    maxProxyReplyBytes?: number | undefined;
};
/**
 * Live client observability snapshot.
 */
export type ClientStats = {
    pool: import("./pool.js").PoolStats & {
        idle: number;
    };
    h2: {
        active: number;
        draining: number;
        coalesced: number;
    };
    tickets: {
        cached: number;
        offered: number;
        stored: number;
    };
    retries: number;
};
export type ClientOptions = {
    /**
     * raw-TCP socket factory
     */
    connect?: import("./proxy/index.js").ConnectFn | undefined;
    /**
     * proxy URL or config
     */
    proxy?: string | import("./proxy/index.js").ProxyConfig | null | undefined;
    /**
     * certificate verification policy
     */
    trust?: import("./trust/index.js").TrustConfig | undefined;
    /**
     * TLS handshake options
     */
    tls?: import("./tls/connect.js").TlsOptions | undefined;
    /**
     * phase, idle, and total deadlines
     */
    timeouts?: import("./util/deadline.js").DeadlineOptions | undefined;
    /**
     * enable a per-Client cookie jar
     */
    cookies?: boolean | undefined;
    /**
     * explicit cookie jar instance
     */
    jar?: CookieJar | undefined;
    /**
     * shared TLS 1.3 session ticket store (safe across Worker invocations)
     */
    tickets?: TicketStore | undefined;
    /**
     * default 20
     */
    maxRedirects?: number | undefined;
    /**
     * wire and decoded body cap, default 32 MiB (Infinity opts out)
     */
    maxBodyBytes?: number | undefined;
    /**
     * default true; false disables, 'passthrough' relays coded bytes
     */
    decompress?: boolean | "passthrough" | undefined;
    /**
     * extra streaming decoders
     */
    decoders?: Record<string, import("./client/decode.js").BodyDecoder> | undefined;
    /**
     * injected AEAD implementations
     */
    ciphers?: {
        chacha20?: import("./tls/aead.js").AeadOptions["impl"];
    } | undefined;
    /**
     * injected key-exchange implementations
     */
    groups?: {
        x25519mlkem768?: import("./tls/hybrid.js").MlKem768;
    } | undefined;
    /**
     * default true
     */
    keepAlive?: boolean | undefined;
    /**
     * coherent TLS/HTTP/2/header fingerprint profile
     */
    profile?: import("./profiles.js").FingerprintProfile | undefined;
    /**
     * lowercased header order with optional `'*'` marker
     */
    headerOrder?: readonly string[] | undefined;
    /**
     * HTTP/2 pseudo-header order
     */
    http2PseudoHeaderOrder?: string[] | undefined;
    /**
     * per-field HPACK indexing policy
     */
    http2HpackIndexing?: Record<string, "without" | "incremental" | "never"> | undefined;
    /**
     * HTTP/2 SETTINGS flight as [id, value] pairs
     */
    http2Settings?: [number, number][] | undefined;
    /**
     * HTTP/2 connection-level receive window size
     */
    http2ConnectionWindow?: number | undefined;
    /**
     * HTTP/2 request HEADERS priority metadata
     */
    http2HeadersPriority?: {
        exclusive?: boolean;
        streamDependency?: number;
        weight?: number;
    } | undefined;
    /**
     * offer HTTP/2 via ALPN, default true
     */
    http2?: boolean | undefined;
    /**
     * never delegate to platform fetch
     */
    forceTunnel?: boolean | undefined;
    /**
     * delegation target, default globalThis.fetch
     */
    nativeFetch?: FetchLike | undefined;
    /**
     * HTTP/1.1 connection pool sizing
     */
    pool?: import("./pool.js").PoolOptions | undefined;
    limits?: Limits | undefined;
    /**
     * injectable randomness and keygen
     */
    deps?: import("./tls/connect.js").TlsDeps | undefined;
    /**
     * aborts every request made by this Client
     */
    signal?: AbortSignal | undefined;
    /**
     * epoch ms override for certificate validity and tickets
     */
    now?: number | undefined;
};
import { ConnectionPool } from './pool.js';
import { CookieJar } from './client/cookies.js';
import { TicketStore } from './tls/tickets.js';
export { CookieJar, ConnectionPool };
