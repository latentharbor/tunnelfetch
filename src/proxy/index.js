// Proxy tunnels: turn "reach host:port" into a raw byte duplex.

import { ConfigError, codes } from '../errors.js';
import { quietClose } from '../util/bytes.js';
import { FIELD_VALUE_RE } from '../http1/grammar.js';
import { openDirect } from './direct.js';
import { openHttpConnect } from './http-connect.js';
import { openSocks5 } from './socks5.js';
import { validateTarget } from './tunnel.js';

/**
 * @typedef {{ readable: ReadableStream<Uint8Array>, writable: WritableStream<Uint8Array>,
 *             opened?: Promise<unknown>, close?: () => Promise<void> }} Duplex
 * @typedef {(addr: {hostname: string, port: number},
 *            opts?: {secureTransport?: 'off'|'on'|'starttls', allowHalfOpen?: boolean}) => Duplex} ConnectFn
 * @typedef {{ protocol: 'http'|'https'|'socks5'|'socks5h', hostname: string, port: number,
 *             username?: string, password?: string,
 *             proxyConnection?: string | null }} ProxyConfig
 */

const DEFAULT_PORTS = { http: 8080, https: 443, socks5: 1080, socks5h: 1080 };
const NORMALISED_PROXY = Symbol('tunnelfetch.proxy');

/**
 * Normalise a proxy spec (URL string or config object). Returns null for absent/empty specs.
 * Normalised outputs carry a private brand so repeated calls return in O(1) while externally
 * frozen caller objects are still validated.
 * @param {string | ProxyConfig | null | undefined} spec
 * @returns {ProxyConfig | null}
 */
export function parseProxy(spec) {
  if (spec == null || spec === '') return null;
  if (typeof spec === 'object') {
    return /** @type {Record<symbol, boolean>} */ (spec)[NORMALISED_PROXY] ? spec : normalise(spec);
  }
  if (typeof spec !== 'string') {
    throw new ConfigError(codes.CONFIG_INVALID, 'proxy specification must be a URL string or object');
  }

  const trimmed = spec.trim();
  if (trimmed === '') return null;

  let url;
  try {
    url = new URL(trimmed);
  } catch {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      `proxy "${spec}" is not a URL; expected scheme://[user:pass@]host[:port] with a scheme of ` +
        'http, https, socks5 or socks5h',
    );
  }
  const protocol = url.protocol.replace(/:$/, '').toLowerCase();
  return normalise({
    protocol,
    hostname: url.hostname.replace(/^\[|\]$/g, ''),
    port: url.port ? Number(url.port) : explicitPort(trimmed),
    username: url.username ? decodePart(url.username, 'username', trimmed) : undefined,
    password: url.password ? decodePart(url.password, 'password', trimmed) : undefined,
  });
}

/** @private */
function explicitPort(spec) {
  const sep = spec.indexOf('://');
  if (sep === -1) return undefined;
  const authority = spec.slice(sep + 3).split(/[/?#]/, 1)[0];
  const hostPart = authority.includes('@') ? authority.slice(authority.lastIndexOf('@') + 1) : authority;
  const m = /^(?:\[[^\]]*\]|[^:]*)(?::(\d+))?$/.exec(hostPart);
  return m && m[1] !== undefined ? Number(m[1]) : undefined;
}

/** @private */
function decodePart(value, what, spec) {
  try {
    return decodeURIComponent(value);
  } catch {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      `proxy ${what} in "${spec}" contains a malformed percent-escape`,
      { what },
    );
  }
}

/** @private */
function normalise(cfg) {
  const protocol = String(cfg.protocol ?? '').toLowerCase().replace(/:$/, '');
  if (!(protocol in DEFAULT_PORTS)) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      `proxy protocol "${protocol}" is not supported; use http, https, socks5 or socks5h`,
      { protocol },
    );
  }
  if (typeof cfg.hostname !== 'string' || !cfg.hostname) {
    throw new ConfigError(codes.CONFIG_INVALID, 'proxy configuration has no hostname');
  }
  if (/[\x00-\x1f\x7f\s]/.test(cfg.hostname)) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      'proxy hostname contains whitespace or a control character',
      { hostname: cfg.hostname },
    );
  }
  const port = cfg.port ?? DEFAULT_PORTS[protocol];
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new ConfigError(codes.CONFIG_INVALID, `proxy port ${port} is out of range`, { port });
  }
  if (cfg.username != null && typeof cfg.username !== 'string') {
    throw new ConfigError(codes.CONFIG_INVALID, 'proxy username must be a string');
  }
  if (cfg.password != null && typeof cfg.password !== 'string') {
    throw new ConfigError(codes.CONFIG_INVALID, 'proxy password must be a string');
  }
  if (cfg.password != null && cfg.password !== '' && !cfg.username) {
    throw new ConfigError(codes.CONFIG_INVALID, 'proxy password given without a username');
  }
  const normProtocol = protocol === 'socks5h' ? 'socks5' : protocol;
  if ((normProtocol === 'http' || normProtocol === 'https') && cfg.username?.includes(':')) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      'HTTP proxy username must not contain ":" (RFC 7617)',
    );
  }
  if (
    cfg.proxyConnection !== undefined &&
    cfg.proxyConnection !== null &&
    (typeof cfg.proxyConnection !== 'string' || !FIELD_VALUE_RE.test(cfg.proxyConnection))
  ) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      'proxyConnection must be null, undefined, or a valid HTTP field value with no control bytes',
    );
  }

  const out = {
    protocol: normProtocol,
    hostname: cfg.hostname,
    port,
    username: cfg.username || undefined,
    password: cfg.password || undefined,
    proxyConnection: cfg.proxyConnection,
  };
  Object.defineProperty(out, NORMALISED_PROXY, { value: true });
  return Object.freeze(out);
}

/**
 * Open a byte tunnel to `target`, through `proxy` if given.
 * @param {object} args
 * @param {ProxyConfig | string | null} [args.proxy]
 * @param {{hostname: string, port: number}} args.target
 * @param {ConnectFn} args.connect
 * @param {AbortSignal} [args.signal]
 * @param {object} [args.limits]
 * @returns {Promise<Duplex & { proxied: boolean }>}
 */
export async function openTunnel({ proxy, target, connect, signal, limits = {} }) {
  if (typeof connect !== 'function') {
    throw new ConfigError(codes.CONFIG_INVALID, 'openTunnel requires a connect function');
  }
  validateTarget(target);
  const cfg = parseProxy(proxy);

  if (!cfg) {
    const socket = await openDirect({ target, connect, signal });
    return {
      readable: socket.readable,
      writable: socket.writable,
      opened: socket.opened,
      close: () => socket.close?.(),
      socket,
      proxied: false,
    };
  }
  if (cfg.protocol === 'http' || cfg.protocol === 'https') {
    return { ...(await openHttpConnect({ proxy: cfg, target, connect, signal, limits })), proxied: true };
  }
  if (cfg.protocol === 'socks5') {
    return { ...(await openSocks5({ proxy: cfg, target, connect, signal })), proxied: true };
  }
  /* c8 ignore next */
  throw new ConfigError(codes.CONFIG_INVALID, `unreachable proxy protocol ${cfg.protocol}`);
}

export { quietClose as closeQuietly, openDirect, openHttpConnect, openSocks5 };
