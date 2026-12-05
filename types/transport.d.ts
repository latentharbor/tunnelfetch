/**
 * @typedef {object} TransportTarget
 * @property {URL} url
 * @property {string} hostname IPv6 unbracketed
 * @property {number} port explicit port, or the scheme default
 * @property {boolean} secure whether the scheme is https:
 */
/**
 * Split a request URL into what the transport needs. Throws ConfigError on invalid URLs or
 * any scheme other than http: and https:.
 * @param {string | URL} input
 * @returns {TransportTarget}
 */
export function targetFromUrl(input: string | URL): TransportTarget;
/**
 * @typedef {object} ConnectionInfo
 * @property {string} url
 * @property {boolean} proxied
 * @property {string | null} proxy the proxy actually used, credentials omitted
 * @property {import('./tls/connect.js').TlsSessionInfo | null} tls null for cleartext
 */
/**
 * @typedef {object} Connection
 * @property {ReadableStream<Uint8Array>} readable
 * @property {WritableStream<Uint8Array>} writable
 * @property {() => Promise<void> | void} close
 * @property {ConnectionInfo} info
 * @property {import('./trust/index.js').ParsedCertificate | null} [peerCertificate]
 * @property {DeadlineController} deadlines
 * @property {boolean} ownsDeadlines
 */
/**
 * @typedef {object} OpenConnectionOptions
 * @property {string | URL} url
 * @property {import('./proxy/index.js').ConnectFn} connect
 * @property {string | import('./proxy/index.js').ProxyConfig | null} [proxy]
 * @property {import('./trust/index.js').TrustConfig} [trust]
 * @property {DeadlineController} [deadlines]
 * @property {import('./tls/connect.js').TlsOptions} [tls]
 * @property {string[]} [alpn]
 * @property {{ offer?: import('./tls/connect.js').ResumptionOffer | null,
 *   onTicket?: (t: import('./tls/connect.js').CapturedTicket) => void }} [resumption]
 * @property {import('./tls/connect.js').TlsDeps} [deps]
 * @property {AbortSignal} [signal]
 * @property {{ maxProxyReplyBytes?: number }} [limits]
 * @property {number} [now]
 */
/**
 * Open a connection carrying application bytes for `url`.
 * @param {OpenConnectionOptions} args
 * @returns {Promise<Connection>}
 */
export function openConnection({ url, connect, proxy, trust, deadlines, tls, alpn, resumption, deps, signal, limits, now, }: OpenConnectionOptions): Promise<Connection>;
/**
 * @typedef {{ ok: true, reason: null } | { ok: false, reason: string }} NativeFetchVerdict
 */
/**
 * @typedef {object} NativeFetchQuery
 * @property {import('./proxy/index.js').ProxyConfig | string | null} [proxy]
 * @property {import('./trust/index.js').TrustConfig | null} [trust]
 * @property {import('./tls/connect.js').TlsOptions | null} [tls]
 * @property {boolean} [forceTunnel]
 * @property {boolean} [cookies]
 * @property {object | null} [jar]
 * @property {Record<string, unknown> | null} [timeouts]
 * @property {number} [maxBodyBytes]
 * @property {Record<string, unknown> | null} [decoders]
 * @property {boolean | 'passthrough'} [decompress]
 * @property {readonly string[] | null} [headerOrder]
 * @property {Array<[string, string]> | null} [profileHeaders]
 * @property {boolean} [http2]
 * @property {AbortSignal | null} [signal]
 */
/**
 * Decide whether the platform's own fetch() can satisfy every requested option in full.
 * @param {NativeFetchQuery} query
 * @returns {NativeFetchVerdict}
 */
export function nativeFetchCanServe({ proxy, trust, tls, forceTunnel, cookies, jar, timeouts, maxBodyBytes, decoders, decompress, headerOrder, profileHeaders, http2, signal, }: NativeFetchQuery): NativeFetchVerdict;
export type TransportTarget = {
    url: URL;
    /**
     * IPv6 unbracketed
     */
    hostname: string;
    /**
     * explicit port, or the scheme default
     */
    port: number;
    /**
     * whether the scheme is https:
     */
    secure: boolean;
};
export type ConnectionInfo = {
    url: string;
    proxied: boolean;
    /**
     * the proxy actually used, credentials omitted
     */
    proxy: string | null;
    /**
     * null for cleartext
     */
    tls: import("./tls/connect.js").TlsSessionInfo | null;
};
export type Connection = {
    readable: ReadableStream<Uint8Array>;
    writable: WritableStream<Uint8Array>;
    close: () => Promise<void> | void;
    info: ConnectionInfo;
    peerCertificate?: import("./trust/index.js").ParsedCertificate | null | undefined;
    deadlines: DeadlineController;
    ownsDeadlines: boolean;
};
export type OpenConnectionOptions = {
    url: string | URL;
    connect: import("./proxy/index.js").ConnectFn;
    proxy?: string | import("./proxy/index.js").ProxyConfig | null | undefined;
    trust?: import("./trust/index.js").TrustConfig | undefined;
    deadlines?: DeadlineController | undefined;
    tls?: import("./tls/connect.js").TlsOptions | undefined;
    alpn?: string[] | undefined;
    resumption?: {
        offer?: import("./tls/connect.js").ResumptionOffer | null;
        onTicket?: (t: import("./tls/connect.js").CapturedTicket) => void;
    } | undefined;
    deps?: import("./tls/connect.js").TlsDeps | undefined;
    signal?: AbortSignal | undefined;
    limits?: {
        maxProxyReplyBytes?: number;
    } | undefined;
    now?: number | undefined;
};
export type NativeFetchVerdict = {
    ok: true;
    reason: null;
} | {
    ok: false;
    reason: string;
};
export type NativeFetchQuery = {
    proxy?: string | import("./proxy/index.js").ProxyConfig | null | undefined;
    trust?: import("./trust/index.js").TrustConfig | null | undefined;
    tls?: import("./tls/connect.js").TlsOptions | null | undefined;
    forceTunnel?: boolean | undefined;
    cookies?: boolean | undefined;
    jar?: object | null | undefined;
    timeouts?: Record<string, unknown> | null | undefined;
    maxBodyBytes?: number | undefined;
    decoders?: Record<string, unknown> | null | undefined;
    decompress?: boolean | "passthrough" | undefined;
    headerOrder?: readonly string[] | null | undefined;
    profileHeaders?: [string, string][] | null | undefined;
    http2?: boolean | undefined;
    signal?: AbortSignal | null | undefined;
};
import { DeadlineController } from './util/deadline.js';
