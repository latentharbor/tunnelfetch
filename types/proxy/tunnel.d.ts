/**
 * Validate a tunnel target's hostname and port before dialling or composing CONNECT.
 * Rejects C0/DEL control bytes, whitespace, non-ASCII, and URI authority delimiters.
 * @param {{ hostname: string, port: number }} target
 */
export function validateTarget(target: {
    hostname: string;
    port: number;
}): void;
/**
 * Race an async operation against an AbortSignal, invoking `onAbort` immediately on abort so
 * sockets/readers never leak even when the underlying promise settles late or never settles.
 * @template T
 * @param {AbortSignal | undefined} signal
 * @param {(reason: unknown) => void} onAbort
 * @param {() => Promise<T>} fn
 * @returns {Promise<T>}
 */
export function raceAbort<T>(signal: AbortSignal | undefined, onAbort: (reason: unknown) => void, fn: () => Promise<T>): Promise<T>;
/**
 * Open a raw socket and await `socket.opened` with full AbortSignal leak protection.
 * @param {object} args
 * @param {string} args.hostname
 * @param {number} args.port
 * @param {import('./index.js').ConnectFn} args.connect
 * @param {'off' | 'on' | 'starttls'} args.secureTransport
 * @param {AbortSignal} [args.signal]
 * @param {string} args.label human-readable destination for error messages
 * @param {boolean} [args.wrapOpenError] wrap `opened` failures as PROXY_UNREACHABLE
 * @param {Record<string, unknown>} [args.detail]
 * @returns {Promise<import('./index.js').Duplex>}
 */
export function dialSocket({ hostname, port, connect, secureTransport, signal, label, wrapOpenError, detail, }: {
    hostname: string;
    port: number;
    connect: import("./index.js").ConnectFn;
    secureTransport: "off" | "on" | "starttls";
    signal?: AbortSignal | undefined;
    label: string;
    wrapOpenError?: boolean | undefined;
    detail?: Record<string, unknown> | undefined;
}): Promise<import("./index.js").Duplex>;
/**
 * Wrap a proxy handshake's buffered reader plus its socket as a byte stream, promoting to
 * direct zero-copy BYOB reads once any handshake leftovers have been drained.
 * @param {{ readable: ReadableStream<Uint8Array> }} socket
 * @param {import('../util/bytes.js').ByteReader} reader
 * @returns {ReadableStream<Uint8Array>}
 */
export function tunnelReadable(socket: {
    readable: ReadableStream<Uint8Array>;
}, reader: import("../util/bytes.js").ByteReader): ReadableStream<Uint8Array>;
/**
 * Wrap a socket and its post-handshake reader into a ProxyTunnel duplex.
 * @param {import('./index.js').Duplex} socket
 * @param {import('../util/bytes.js').ByteReader} reader
 * @returns {import('./http-connect.js').ProxyTunnel}
 */
export function tunnelFrom(socket: import("./index.js").Duplex, reader: import("../util/bytes.js").ByteReader): import("./http-connect.js").ProxyTunnel;
