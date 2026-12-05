// Transport assembly: URL in, byte duplex out.

import { ConfigError, codes } from './errors.js';
import { openTunnel, parseProxy } from './proxy/index.js';
import { connectTls } from './tls/connect.js';
import { verifyChain } from './trust/index.js';
import { quietClose } from './util/bytes.js';
import { DeadlineController } from './util/deadline.js';

const DEFAULT_PORT = { 'http:': 80, 'https:': 443 };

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
export function targetFromUrl(input) {
  let url;
  if (input instanceof URL) {
    url = input;
  } else {
    try {
      url = new URL(String(input));
    } catch {
      throw new ConfigError(codes.CONFIG_INVALID, `invalid URL "${input}"`);
    }
  }
  const defaultPort = DEFAULT_PORT[url.protocol];
  if (!defaultPort) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      `unsupported URL scheme "${url.protocol}"; only http: and https: are supported`,
      { scheme: url.protocol },
    );
  }
  const port = url.port ? Number(url.port) : defaultPort;
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  return { url, hostname, port, secure: url.protocol === 'https:' };
}

/** @private */
function formatProxyInfo(proxyConfig) {
  if (!proxyConfig) return null;
  const host = proxyConfig.hostname.includes(':')
    ? `[${proxyConfig.hostname}]`
    : proxyConfig.hostname;
  return `${proxyConfig.protocol}://${host}:${proxyConfig.port}`;
}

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
export async function openConnection({
  url,
  connect,
  proxy = null,
  trust = { mode: 'system' },
  deadlines,
  tls = {},
  alpn,
  resumption,
  deps = {},
  signal,
  limits = {},
  now,
}) {
  const target = targetFromUrl(url);
  const proxyConfig = parseProxy(proxy);

  if ((tls?.omitExtensions ?? []).includes(5) && trust?.revocation === 'require-staple') {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      "tls.omitExtensions drops status_request (5) while trust.revocation is 'require-staple'. " +
        'Without status_request a server is not asked to staple, so no staple can arrive and every ' +
        'connection would fail. Keep the extension, or relax the revocation policy.',
    );
  }
  const owns = !deadlines;
  const dl = deadlines ?? new DeadlineController({}, { signal });

  try {
    dl.beginPhase('connect');
    const tunnel = await dl.race(
      openTunnel({
        proxy: proxyConfig,
        target: { hostname: target.hostname, port: target.port },
        connect,
        signal: dl.signal,
        limits,
      }),
    );
    dl.endPhase();

    const proxyLabel = formatProxyInfo(proxyConfig);

    if (!target.secure) {
      return {
        readable: tunnel.readable,
        writable: tunnel.writable,
        close: async () => {
          try {
            await quietClose(tunnel);
          } finally {
            if (owns) dl.dispose();
          }
        },
        info: {
          url: target.url.href,
          proxied: tunnel.proxied,
          proxy: proxyLabel,
          tls: null,
        },
        deadlines: dl,
        ownsDeadlines: owns,
      };
    }

    dl.beginPhase('handshake');
    let session;
    try {
      session = await dl.race(
        connectTls({
          transport: tunnel,
          hostname: target.hostname,
          verifyPeer: (chain, hostname, details) =>
            verifyChain({ chain, hostname, trust, now, ocspResponse: details?.ocspResponse ?? null }),
          options: assembleTlsOptions(tls, alpn, resumption),
          deps,
        }),
      );
    } catch (err) {
      await quietClose(tunnel);
      throw err;
    }
    dl.endPhase();

    return {
      get readable() {
        return session.readable;
      },
      get writable() {
        return session.writable;
      },
      record: session.record,
      close: async () => {
        try {
          await quietClose(session);
        } finally {
          await quietClose(tunnel);
          if (owns) dl.dispose();
        }
      },
      info: {
        url: target.url.href,
        proxied: tunnel.proxied,
        proxy: proxyLabel,
        tls: session.info,
      },
      peerCertificate: session.peer,
      deadlines: dl,
      ownsDeadlines: owns,
    };
  } catch (err) {
    if (owns) dl.dispose();
    throw err;
  }
}

/** @private */
function assembleTlsOptions(tls, alpn, resumption) {
  const offer = resumption?.offer ?? null;
  const onTicket = resumption?.onTicket ?? null;
  if (!offer && !onTicket && !(alpn && !tls.alpn)) return tls;
  const out = { ...tls };
  if (alpn && !tls.alpn) out.alpn = alpn;
  if (offer) out.psk = offer;
  if (onTicket) out.onSessionTicket = onTicket;
  return out;
}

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
export function nativeFetchCanServe({
  proxy,
  trust,
  tls,
  forceTunnel,
  cookies,
  jar,
  timeouts,
  maxBodyBytes,
  decoders,
  decompress,
  headerOrder,
  profileHeaders,
  http2,
  signal,
}) {
  if (forceTunnel) return { ok: false, reason: 'forceTunnel was requested' };
  if (proxy) return { ok: false, reason: 'a proxy was configured and fetch() has no proxy option' };
  const mode = trust?.mode ?? 'system';
  if (mode !== 'system') {
    return {
      ok: false,
      reason: `trust mode "${mode}" cannot be expressed to the platform's fetch(), which exposes ` +
        'no certificate hooks',
    };
  }
  if (trust?.revocation !== undefined && trust.revocation !== 'staple') {
    return {
      ok: false,
      reason: `trust.revocation "${trust.revocation}" cannot be honoured by the platform's fetch()`,
    };
  }
  if (tls && Object.keys(tls).length > 0) {
    return { ok: false, reason: 'TLS options were supplied that fetch() cannot honour' };
  }
  if (cookies || jar) {
    return { ok: false, reason: "cookie jar cannot be managed through the platform's fetch()" };
  }
  if (timeouts && Object.keys(timeouts).length > 0) {
    return { ok: false, reason: "phase timeouts cannot be enforced by the platform's fetch()" };
  }
  if (maxBodyBytes !== undefined) {
    return { ok: false, reason: "maxBodyBytes cannot be enforced by the platform's fetch()" };
  }
  if (decoders && Object.keys(decoders).length > 0) {
    return { ok: false, reason: "custom decoders cannot be applied to the platform's fetch()" };
  }
  if (decompress === false || decompress === 'passthrough') {
    return {
      ok: false,
      reason: `decompress "${decompress}" cannot be honoured by the platform's fetch()`,
    };
  }
  if (headerOrder) {
    return { ok: false, reason: "custom headerOrder cannot be preserved by the platform's fetch()" };
  }
  if (profileHeaders && profileHeaders.length > 0) {
    return { ok: false, reason: "profileHeaders cannot be ordered by the platform's fetch()" };
  }
  if (http2 === false) {
    return { ok: false, reason: "http2: false cannot be enforced by the platform's fetch()" };
  }
  if (signal) {
    return { ok: false, reason: "client-level signal cannot be combined with the platform's fetch()" };
  }
  return { ok: true, reason: null };
}
