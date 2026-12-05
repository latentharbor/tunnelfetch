// Fingerprint profiles: coherent multi-layer network identities (TLS, HTTP/2, headers, capabilities).

import { ConfigError, codes } from './errors.js';
import { CURL_EXTENSION_ORDER, SHUFFLE_EXTENSIONS } from './tls/handshake-messages.js';
import { CURL_HEADER_ORDER } from './client/header-order.js';

/**
 * @typedef {object} FingerprintProfile
 * @property {string} name
 * @property {object} [tls] merged into `tls`
 * @property {readonly string[]} [headerOrder]
 * @property {readonly (readonly [number, number])[]} [http2Settings]
 * @property {number} [http2ConnectionWindow]
 * @property {readonly string[]} [http2PseudoHeaderOrder]
 * @property {Readonly<Record<string, 'incremental' | 'without' | 'never'>>} [http2HpackIndexing]
 * @property {Readonly<{ exclusive: boolean, streamDependency: number, weight: number }>} [http2HeadersPriority]
 * @property {readonly (readonly [string, string])[]} [headers] default request headers, in order
 * @property {Readonly<Record<string, unknown>>} [ciphers] bundled cipher implementations
 * @property {Readonly<Record<string, unknown>>} [groups] bundled key-exchange implementations
 * @property {Readonly<Record<string, unknown>>} [decoders] bundled content-encoding decoders
 * @property {readonly string[]} [requires] capabilities required for this identity
 *   (`'cipher:chacha20'`, `'group:x25519mlkem768'`, `'decoder:br'`, `'decoder:zstd'`)
 */

/** curl 8.21.0 / OpenSSL 3.6.3 captured profile (default identity). */
export const curl = Object.freeze({
  name: 'curl/8.21.0',
  tls: Object.freeze({
    alpn: Object.freeze(['h2', 'http/1.1']),
    extensionOrder: CURL_EXTENSION_ORDER,
    grease: false,
  }),
  headerOrder: CURL_HEADER_ORDER,
  headers: Object.freeze([Object.freeze(['User-Agent', 'curl/8.21.0'])]),
  http2Settings: Object.freeze([
    Object.freeze([3, 100]),
    Object.freeze([4, 65536]),
    Object.freeze([2, 0]),
  ]),
  http2PseudoHeaderOrder: Object.freeze([':method', ':scheme', ':authority', ':path']),
  http2HpackIndexing: Object.freeze({ ':path': 'without' }),
  requires: Object.freeze([]),
});

/**
 * Chrome 150 captured profile declaration (TLS, HTTP/2, headers).
 * Requires ChaCha20, X25519MLKEM768, brotli, and zstd — supply them via options or import the
 * self-contained profile from `tunnelfetch/profile/chrome`.
 */
export const chrome = Object.freeze({
  name: 'chrome/150',
  tls: Object.freeze({
    ciphers: Object.freeze([0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030]),
    groups: Object.freeze([0x11ec, 0x001d, 0x0017, 0x0018]),
    offerGroups: Object.freeze([0x11ec, 0x001d]),
    sigSchemes: Object.freeze([0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]),
    alpn: Object.freeze(['h2', 'http/1.1']),
    extensionOrder: SHUFFLE_EXTENSIONS,
    grease: true,
  }),
  http2Settings: Object.freeze([
    Object.freeze([1, 65536]),
    Object.freeze([2, 0]),
    Object.freeze([4, 6291456]),
    Object.freeze([6, 262144]),
  ]),
  http2ConnectionWindow: 15663105 + 65535,
  http2HpackIndexing: Object.freeze({ ':path': 'without' }),
  http2HeadersPriority: Object.freeze({ exclusive: true, streamDependency: 0, weight: 255 }),
  http2PseudoHeaderOrder: Object.freeze([':method', ':authority', ':scheme', ':path']),
  headerOrder: Object.freeze([
    'host',
    'sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform',
    'upgrade-insecure-requests', 'user-agent', 'accept',
    'sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-user', 'sec-fetch-dest',
    'accept-encoding', 'accept-language', 'priority',
    '*',
    'content-length', 'content-type',
  ]),
  headers: Object.freeze([Object.freeze(['Accept-Encoding', 'gzip, deflate, br, zstd'])]),
  requires: Object.freeze([
    'cipher:chacha20',
    'group:x25519mlkem768',
    'decoder:br',
    'decoder:zstd',
  ]),
});

/** @type {Record<string, FingerprintProfile>} */
export const profiles = Object.freeze({ curl, chrome });

/**
 * Fold a profile into Client options, failing closed if any declared requirement is unmet.
 * Explicit caller options always win over profile defaults.
 * @param {object} options
 * @returns {object}
 */
export function applyProfile(options) {
  const p = options.profile;
  if (!p) return options;
  if (typeof p !== 'object' || !p.name) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      'profile must be a fingerprint profile object; see `profiles` for the built-in ones',
    );
  }

  // An explicit caller key (even null/undefined) overrides the profile's bundled implementation.
  const supplied = (kind, what) => {
    const overrides = options[kind];
    if (overrides && Object.prototype.hasOwnProperty.call(overrides, what)) {
      return Boolean(overrides[what]);
    }
    return Boolean(p[kind]?.[what]);
  };

  const missing = [];
  for (const need of p.requires ?? []) {
    if (typeof need !== 'string') {
      missing.push(String(need));
      continue;
    }
    const colon = need.indexOf(':');
    const kind = colon === -1 ? need : need.slice(0, colon);
    const what = colon === -1 ? '' : need.slice(colon + 1);
    if (kind === 'decoder') {
      if (!what || !supplied('decoders', what)) missing.push(need);
    } else if (kind === 'cipher') {
      if (!what || !supplied('ciphers', what)) missing.push(need);
    } else if (kind === 'group') {
      if (!what || !supplied('groups', what)) missing.push(need);
    } else if (kind === 'http2') {
      if (options.http2 !== false) missing.push(need);
    } else {
      // Unknown requirement prefix: fail closed.
      missing.push(need);
    }
  }
  if (missing.length) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      `the "${p.name}" profile cannot be presented honestly: ${missing.join(', ')} ` +
        `${missing.length === 1 ? 'is' : 'are'} missing. For the Chrome identity with bundled WASM ` +
        "primitives, import { chrome } from 'tunnelfetch/profile/chrome'; otherwise supply the " +
        'missing pieces through `decoders`, `ciphers`, and `groups`.',
      { profile: p.name, missing },
    );
  }

  const out = { ...options };
  if (p.tls) {
    out.tls = { ...p.tls, ...(options.tls ?? {}) };
    if (options.http2 === false && options.tls?.alpn === undefined && Array.isArray(out.tls.alpn)) {
      out.tls.alpn = out.tls.alpn.filter((proto) => proto !== 'h2');
    }
  }
  for (const kind of ['ciphers', 'groups', 'decoders']) {
    if (p[kind]) out[kind] = { ...p[kind], ...(options[kind] ?? {}) };
  }
  for (const key of [
    'headerOrder',
    'http2Settings',
    'http2ConnectionWindow',
    'http2PseudoHeaderOrder',
    'http2HpackIndexing',
    'http2HeadersPriority',
  ]) {
    if (options[key] === undefined && p[key] != null) out[key] = p[key];
  }
  if (p.headers) out.profileHeaders = p.headers;
  return out;
}
