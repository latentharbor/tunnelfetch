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
    constructor(code: string, message: string, detail?: Record<string, unknown>);
    code: string;
    detail: Record<string, unknown> | undefined;
}
/** Proxy handshake failed: CONNECT refused, SOCKS5 rejected, auth required. */
export class ProxyError extends TunnelFetchError {
}
/** HTTP/1.1 wire format: malformed message, ambiguous framing, truncated body. */
export class HttpError extends TunnelFetchError {
}
/** TLS record layer, handshake, or a peer alert. */
export class TlsError extends TunnelFetchError {
}
/** HTTP/2 framing, streams, flow control, HPACK, or peer GOAWAY/RST_STREAM. */
export class Http2Error extends TunnelFetchError {
}
/** Peer selected a TLS feature deliberately not implemented here. */
export class TlsUnsupportedError extends TlsError {
}
/** Certificate chain, trust anchor, name matching, validity, or constraint failure. */
export class CertificateError extends TunnelFetchError {
}
/** A deadline elapsed (`detail.phase` identifies which one). */
export class TimeoutError extends TunnelFetchError {
}
/** A configured limit was exceeded (body size, header size, redirect count). */
export class LimitError extends TunnelFetchError {
}
/** Caller configuration is invalid or unsatisfiable. */
export class ConfigError extends TunnelFetchError {
}
export const codes: Readonly<{
    readonly PROXY_CONNECT_REFUSED: "PROXY_CONNECT_REFUSED";
    readonly PROXY_AUTH_REQUIRED: "PROXY_AUTH_REQUIRED";
    readonly PROXY_AUTH_FAILED: "PROXY_AUTH_FAILED";
    readonly PROXY_PROTOCOL: "PROXY_PROTOCOL";
    readonly PROXY_UNREACHABLE: "PROXY_UNREACHABLE";
    readonly SOCKS5_NO_ACCEPTABLE_AUTH: "SOCKS5_NO_ACCEPTABLE_AUTH";
    readonly SOCKS5_REPLY: "SOCKS5_REPLY";
    readonly SOCKS5_ADDR_TYPE: "SOCKS5_ADDR_TYPE";
    readonly HTTP_REQUEST_LINE: "HTTP_REQUEST_LINE";
    readonly HTTP_STATUS_LINE: "HTTP_STATUS_LINE";
    readonly HTTP_HEADER: "HTTP_HEADER";
    readonly HTTP_FRAMING_AMBIGUOUS: "HTTP_FRAMING_AMBIGUOUS";
    readonly HTTP_CHUNK: "HTTP_CHUNK";
    readonly HTTP_BODY_TRUNCATED: "HTTP_BODY_TRUNCATED";
    readonly HTTP_TRAILER: "HTTP_TRAILER";
    readonly HTTP_UPGRADE_UNEXPECTED: "HTTP_UPGRADE_UNEXPECTED";
    readonly TLS_RECORD: "TLS_RECORD";
    readonly TLS_ALERT: "TLS_ALERT";
    readonly TLS_HANDSHAKE: "TLS_HANDSHAKE";
    readonly TLS_TRUNCATED: "TLS_TRUNCATED";
    readonly TLS_VERSION_UNSUPPORTED: "TLS_VERSION_UNSUPPORTED";
    readonly TLS_CIPHER_UNSUPPORTED: "TLS_CIPHER_UNSUPPORTED";
    readonly TLS_GROUP_UNSUPPORTED: "TLS_GROUP_UNSUPPORTED";
    readonly TLS_SIGALG_UNSUPPORTED: "TLS_SIGALG_UNSUPPORTED";
    readonly TLS_EXTENSION_UNSUPPORTED: "TLS_EXTENSION_UNSUPPORTED";
    readonly TLS_ALPN: "TLS_ALPN";
    readonly TLS_PSK: "TLS_PSK";
    readonly TLS_TICKET: "TLS_TICKET";
    readonly HTTP2_PROTOCOL: "HTTP2_PROTOCOL";
    readonly HTTP2_FRAME_SIZE: "HTTP2_FRAME_SIZE";
    readonly HTTP2_SETTINGS: "HTTP2_SETTINGS";
    readonly HTTP2_FLOW_CONTROL: "HTTP2_FLOW_CONTROL";
    readonly HTTP2_STREAM_STATE: "HTTP2_STREAM_STATE";
    readonly HTTP2_STREAM_CLOSED: "HTTP2_STREAM_CLOSED";
    readonly HTTP2_GOAWAY: "HTTP2_GOAWAY";
    readonly HTTP2_COMPRESSION: "HTTP2_COMPRESSION";
    readonly HTTP2_HEADER: "HTTP2_HEADER";
    readonly HTTP2_PUSH_UNEXPECTED: "HTTP2_PUSH_UNEXPECTED";
    readonly HTTP2_TRAILER: "HTTP2_TRAILER";
    readonly CERT_PARSE: "CERT_PARSE";
    readonly CERT_CHAIN_INCOMPLETE: "CERT_CHAIN_INCOMPLETE";
    readonly CERT_UNTRUSTED_ROOT: "CERT_UNTRUSTED_ROOT";
    readonly CERT_SIGNATURE_INVALID: "CERT_SIGNATURE_INVALID";
    readonly CERT_SIGNATURE_WEAK: "CERT_SIGNATURE_WEAK";
    readonly CERT_SIGNATURE_UNSUPPORTED: "CERT_SIGNATURE_UNSUPPORTED";
    readonly CERT_EXPIRED: "CERT_EXPIRED";
    readonly CERT_NOT_YET_VALID: "CERT_NOT_YET_VALID";
    readonly CERT_NAME_MISMATCH: "CERT_NAME_MISMATCH";
    readonly CERT_CONSTRAINT: "CERT_CONSTRAINT";
    readonly CERT_PIN_MISMATCH: "CERT_PIN_MISMATCH";
    readonly OCSP_PARSE: "OCSP_PARSE";
    readonly OCSP_UNVERIFIED: "OCSP_UNVERIFIED";
    readonly OCSP_MISMATCH: "OCSP_MISMATCH";
    readonly OCSP_STALE: "OCSP_STALE";
    readonly OCSP_REVOKED: "OCSP_REVOKED";
    readonly OCSP_UNKNOWN: "OCSP_UNKNOWN";
    readonly OCSP_REQUIRED: "OCSP_REQUIRED";
    readonly HTTP_CONTENT_ENCODING: "HTTP_CONTENT_ENCODING";
    readonly HTTP_CHARSET: "HTTP_CHARSET";
    readonly REDIRECT_INVALID_LOCATION: "REDIRECT_INVALID_LOCATION";
    readonly REDIRECT_LOOP: "REDIRECT_LOOP";
    readonly REDIRECT_SCHEME: "REDIRECT_SCHEME";
    readonly REDIRECT_DISALLOWED: "REDIRECT_DISALLOWED";
    readonly COOKIE_INVALID: "COOKIE_INVALID";
    readonly POOL_CLOSED: "POOL_CLOSED";
    readonly CONNECTION_CLOSED: "CONNECTION_CLOSED";
    readonly TIMEOUT_CONNECT: "TIMEOUT_CONNECT";
    readonly TIMEOUT_HANDSHAKE: "TIMEOUT_HANDSHAKE";
    readonly TIMEOUT_HEADERS: "TIMEOUT_HEADERS";
    readonly TIMEOUT_IDLE: "TIMEOUT_IDLE";
    readonly TIMEOUT_TOTAL: "TIMEOUT_TOTAL";
    readonly LIMIT_BODY: "LIMIT_BODY";
    readonly LIMIT_HEADER: "LIMIT_HEADER";
    readonly LIMIT_REDIRECTS: "LIMIT_REDIRECTS";
    readonly CONFIG_UNSATISFIABLE: "CONFIG_UNSATISFIABLE";
    readonly CONFIG_INVALID: "CONFIG_INVALID";
}>;
export function hex8(n: number): string;
export function hex16(n: number): string;
/**
 * Stable machine-readable error code union derived from {@link codes}.
 */
export type ErrorCode = (typeof codes)[keyof typeof codes];
