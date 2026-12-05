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
export function poolKeySuffix({ proxy, trust, tls }: {
    proxy: import("./proxy/index.js").ProxyConfig | null | undefined;
    trust: import("./trust/index.js").TrustConfig | null | undefined;
    tls: import("./tls/connect.js").TlsOptions | null | undefined;
}): string;
/**
 * Build the pool isolation key covering origin, proxy, trust policy, and TLS options.
 * @param {PoolKeyInput} input
 * @returns {string}
 */
export function poolKey({ scheme, hostname, port, proxy, trust, tls }: PoolKeyInput): string;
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
    constructor({ maxPerKey, maxTotal }?: PoolOptions);
    /** @private @type {Map<string, Array<{ conn: PooledConnection }>>} */
    private _idle;
    /** @private */
    private _total;
    /** @private */
    private _maxPerKey;
    /** @private */
    private _maxTotal;
    /** @private */
    private _closed;
    /** @type {PoolStats} */
    stats: PoolStats;
    get idleCount(): number;
    /**
     * Take an idle connection for `key` (MRU first), or null.
     * @param {string} key
     * @returns {PooledConnection | null}
     */
    take(key: string): PooledConnection | null;
    /**
     * Offer a connection back. Callers must have proven the body reached its declared framed end.
     * Evicts the oldest idle entry per-key or globally (across all keys) before accepting the newest.
     * @param {string} key
     * @param {PooledConnection} conn
     * @param {boolean} eligible
     * @returns {boolean} whether the connection was retained
     */
    release(key: string, conn: PooledConnection, eligible: boolean): boolean;
    /**
     * Close and forget one connection that must not be reused.
     * @param {PooledConnection} conn
     * @returns {Promise<void>}
     */
    discard(conn: PooledConnection): Promise<void>;
    /**
     * Close all idle connections and mark the pool closed.
     * @returns {Promise<void>}
     */
    closeAll(): Promise<void>;
    /** @private */
    private _assertOpen;
}
/**
 * Inputs that determine whether two requests may share a connection.
 */
export type PoolKeyInput = {
    /**
     * URL protocol with colon ('http:' | 'https:')
     */
    scheme: string;
    hostname: string;
    port: number;
    proxy: import("./proxy/index.js").ProxyConfig | null | undefined;
    trust: import("./trust/index.js").TrustConfig | null | undefined;
    tls: import("./tls/connect.js").TlsOptions | null | undefined;
};
export type PooledConnection = import("./transport.js").Connection;
export type PoolOptions = {
    /**
     * idle connections kept per key, default 6
     */
    maxPerKey?: number | undefined;
    /**
     * idle connections kept across all keys, default 24
     */
    maxTotal?: number | undefined;
};
/**
 * Running counters, never reset.
 */
export type PoolStats = {
    hits: number;
    misses: number;
    released: number;
    discarded: number;
    evicted: number;
};
