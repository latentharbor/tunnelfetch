// Typed errors with stable machine-readable codes and structured `detail`.

/**
 * Stable machine-readable error code union derived from {@link codes}.
 * @typedef {(typeof codes)[keyof typeof codes]} ErrorCode
 */

/** Base for everything this package throws. Never thrown directly. */
export class TunnelFetchError extends Error {
  /**
   * @param {string} code machine-readable code, normally an {@link ErrorCode}
   * @param {string} message human-readable message naming concrete wire values
   * @param {Record<string, unknown>} [detail]
   */
  constructor(code, message, detail) {
    super(message);
    this.name = new.target.name;
    this.code = code;
    if (detail) this.detail = detail;
  }
}

/** Proxy handshake failed: CONNECT refused, SOCKS5 rejected, auth required. */
export class ProxyError extends TunnelFetchError {}

/** HTTP/1.1 wire format: malformed message, ambiguous framing, truncated body. */
export class HttpError extends TunnelFetchError {}

/** TLS record layer, handshake, or a peer alert. */
export class TlsError extends TunnelFetchError {}

/** HTTP/2 framing, streams, flow control, HPACK, or peer GOAWAY/RST_STREAM. */
export class Http2Error extends TunnelFetchError {}

/** Peer selected a TLS feature deliberately not implemented here. */
export class TlsUnsupportedError extends TlsError {}

/** Certificate chain, trust anchor, name matching, validity, or constraint failure. */
export class CertificateError extends TunnelFetchError {}

/** A deadline elapsed (`detail.phase` identifies which one). */
export class TimeoutError extends TunnelFetchError {}

/** A configured limit was exceeded (body size, header size, redirect count). */
export class LimitError extends TunnelFetchError {}

/** Caller configuration is invalid or unsatisfiable. */
export class ConfigError extends TunnelFetchError {}

export const codes = Object.freeze(/** @type {const} */ ({
  // proxy
  PROXY_CONNECT_REFUSED: 'PROXY_CONNECT_REFUSED',
  PROXY_AUTH_REQUIRED: 'PROXY_AUTH_REQUIRED',
  PROXY_AUTH_FAILED: 'PROXY_AUTH_FAILED',
  PROXY_PROTOCOL: 'PROXY_PROTOCOL',
  PROXY_UNREACHABLE: 'PROXY_UNREACHABLE',
  SOCKS5_NO_ACCEPTABLE_AUTH: 'SOCKS5_NO_ACCEPTABLE_AUTH',
  SOCKS5_REPLY: 'SOCKS5_REPLY',
  SOCKS5_ADDR_TYPE: 'SOCKS5_ADDR_TYPE',

  // http/1.1
  HTTP_REQUEST_LINE: 'HTTP_REQUEST_LINE',
  HTTP_STATUS_LINE: 'HTTP_STATUS_LINE',
  HTTP_HEADER: 'HTTP_HEADER',
  HTTP_FRAMING_AMBIGUOUS: 'HTTP_FRAMING_AMBIGUOUS',
  HTTP_CHUNK: 'HTTP_CHUNK',
  HTTP_BODY_TRUNCATED: 'HTTP_BODY_TRUNCATED',
  HTTP_TRAILER: 'HTTP_TRAILER',
  HTTP_UPGRADE_UNEXPECTED: 'HTTP_UPGRADE_UNEXPECTED',

  // tls
  TLS_RECORD: 'TLS_RECORD',
  TLS_ALERT: 'TLS_ALERT',
  TLS_HANDSHAKE: 'TLS_HANDSHAKE',
  TLS_TRUNCATED: 'TLS_TRUNCATED',
  TLS_VERSION_UNSUPPORTED: 'TLS_VERSION_UNSUPPORTED',
  TLS_CIPHER_UNSUPPORTED: 'TLS_CIPHER_UNSUPPORTED',
  TLS_GROUP_UNSUPPORTED: 'TLS_GROUP_UNSUPPORTED',
  TLS_SIGALG_UNSUPPORTED: 'TLS_SIGALG_UNSUPPORTED',
  TLS_EXTENSION_UNSUPPORTED: 'TLS_EXTENSION_UNSUPPORTED',
  TLS_ALPN: 'TLS_ALPN',
  TLS_PSK: 'TLS_PSK',
  TLS_TICKET: 'TLS_TICKET',

  // http/2 (RFC 9113) and HPACK (RFC 7541)
  HTTP2_PROTOCOL: 'HTTP2_PROTOCOL',
  HTTP2_FRAME_SIZE: 'HTTP2_FRAME_SIZE',
  HTTP2_SETTINGS: 'HTTP2_SETTINGS',
  HTTP2_FLOW_CONTROL: 'HTTP2_FLOW_CONTROL',
  HTTP2_STREAM_STATE: 'HTTP2_STREAM_STATE',
  HTTP2_STREAM_CLOSED: 'HTTP2_STREAM_CLOSED',
  HTTP2_GOAWAY: 'HTTP2_GOAWAY',
  HTTP2_COMPRESSION: 'HTTP2_COMPRESSION',
  HTTP2_HEADER: 'HTTP2_HEADER',
  HTTP2_PUSH_UNEXPECTED: 'HTTP2_PUSH_UNEXPECTED',
  HTTP2_TRAILER: 'HTTP2_TRAILER',

  // trust
  CERT_PARSE: 'CERT_PARSE',
  CERT_CHAIN_INCOMPLETE: 'CERT_CHAIN_INCOMPLETE',
  CERT_UNTRUSTED_ROOT: 'CERT_UNTRUSTED_ROOT',
  CERT_SIGNATURE_INVALID: 'CERT_SIGNATURE_INVALID',
  CERT_SIGNATURE_WEAK: 'CERT_SIGNATURE_WEAK',
  CERT_SIGNATURE_UNSUPPORTED: 'CERT_SIGNATURE_UNSUPPORTED',
  CERT_EXPIRED: 'CERT_EXPIRED',
  CERT_NOT_YET_VALID: 'CERT_NOT_YET_VALID',
  CERT_NAME_MISMATCH: 'CERT_NAME_MISMATCH',
  CERT_CONSTRAINT: 'CERT_CONSTRAINT',
  CERT_PIN_MISMATCH: 'CERT_PIN_MISMATCH',

  // revocation (stapled OCSP)
  OCSP_PARSE: 'OCSP_PARSE',
  OCSP_UNVERIFIED: 'OCSP_UNVERIFIED',
  OCSP_MISMATCH: 'OCSP_MISMATCH',
  OCSP_STALE: 'OCSP_STALE',
  OCSP_REVOKED: 'OCSP_REVOKED',
  OCSP_UNKNOWN: 'OCSP_UNKNOWN',
  OCSP_REQUIRED: 'OCSP_REQUIRED',

  // client semantics
  HTTP_CONTENT_ENCODING: 'HTTP_CONTENT_ENCODING',
  HTTP_CHARSET: 'HTTP_CHARSET',
  REDIRECT_INVALID_LOCATION: 'REDIRECT_INVALID_LOCATION',
  REDIRECT_LOOP: 'REDIRECT_LOOP',
  REDIRECT_SCHEME: 'REDIRECT_SCHEME',
  REDIRECT_DISALLOWED: 'REDIRECT_DISALLOWED',
  COOKIE_INVALID: 'COOKIE_INVALID',
  POOL_CLOSED: 'POOL_CLOSED',
  CONNECTION_CLOSED: 'CONNECTION_CLOSED',

  // deadlines and limits
  TIMEOUT_CONNECT: 'TIMEOUT_CONNECT',
  TIMEOUT_HANDSHAKE: 'TIMEOUT_HANDSHAKE',
  TIMEOUT_HEADERS: 'TIMEOUT_HEADERS',
  TIMEOUT_IDLE: 'TIMEOUT_IDLE',
  TIMEOUT_TOTAL: 'TIMEOUT_TOTAL',
  LIMIT_BODY: 'LIMIT_BODY',
  LIMIT_HEADER: 'LIMIT_HEADER',
  LIMIT_REDIRECTS: 'LIMIT_REDIRECTS',

  // configuration
  CONFIG_UNSATISFIABLE: 'CONFIG_UNSATISFIABLE',
  CONFIG_INVALID: 'CONFIG_INVALID',
}));

/**
 * Format a byte as 0xNN.
 * @param {number} n
 * @returns {string}
 */
export const hex8 = (n) => `0x${(n & 0xff).toString(16).padStart(2, '0')}`;

/**
 * Format a 16-bit wire value as 0xNNNN.
 * @param {number} n
 * @returns {string}
 */
export const hex16 = (n) => `0x${(n & 0xffff).toString(16).padStart(4, '0')}`;
