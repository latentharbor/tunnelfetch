// tunnelfetch — fetch-shaped HTTP client over raw TCP, userland TLS, HTTP/1.1, and HTTP/2.

/**
 * @typedef {import('./client.js').ClientOptions} ClientOptions
 * @typedef {import('./client.js').ClientStats} ClientStats
 * @typedef {import('./client.js').ResponseDetail} ResponseDetail
 * @typedef {import('./client.js').FetchLike} FetchLike
 * @typedef {import('./trust/index.js').TrustConfig} TrustConfig
 * @typedef {import('./proxy/index.js').ProxyConfig} ProxyConfig
 * @typedef {import('./proxy/index.js').ConnectFn} ConnectFn
 * @typedef {import('./proxy/index.js').Duplex} Duplex
 * @typedef {import('./tls/connect.js').TlsOptions} TlsOptions
 * @typedef {import('./tls/connect.js').TlsSessionInfo} TlsSessionInfo
 * @typedef {import('./errors.js').ErrorCode} ErrorCode
 * @typedef {import('./client/decode.js').BodyDecoder} BodyDecoder
 * @typedef {import('./profiles.js').FingerprintProfile} FingerprintProfile
 * @typedef {import('./util/deadline.js').DeadlineOptions} DeadlineOptions
 * @typedef {import('./pool.js').PoolOptions} PoolOptions
 * @typedef {import('./pool.js').PoolStats} PoolStats
 * @typedef {import('./client/cookies.js').CookieJarOptions} CookieJarOptions
 * @typedef {import('./client/cookies.js').Cookie} Cookie
 */

export { Client, createFetch, install } from './client.js';
export { warmup } from './warmup.js';
export { ConnectionPool, poolKey } from './pool.js';
export { openConnection, targetFromUrl, nativeFetchCanServe } from './transport.js';
export { openTunnel, parseProxy } from './proxy/index.js';
export { resolveConnect, isConnectFn, normaliseSocket, normalisingConnect } from './connect.js';
export { CookieJar } from './client/cookies.js';
export { TicketStore } from './tls/tickets.js';
export { verifyChain, rootStoreProvenance } from './trust/index.js';

export {
  TunnelFetchError,
  ProxyError,
  HttpError,
  TlsError,
  TlsUnsupportedError,
  Http2Error,
  CertificateError,
  TimeoutError,
  LimitError,
  ConfigError,
  codes,
} from './errors.js';

import { createFetch } from './client.js';

/** Ready-made fetch with default options (creates and closes a Client per call). */
export const fetch = createFetch();
export { profiles, curl, chrome, applyProfile } from './profiles.js';
