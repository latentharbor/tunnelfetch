/**
 * Refuse HelloRequest at any point in a TLS 1.2 handshake (renegotiation is forbidden).
 * @returns {never}
 */
export function refuseHelloRequest(): never;
/**
 * Run a TLS 1.2 handshake over a byte duplex (`options.versions` is pinned to `[TLS12]`).
 * @param {object} args
 * @param {import('./connect.js').ByteDuplex} args.transport
 * @param {string} args.hostname
 * @param {import('./handshake.js').VerifyPeer} args.verifyPeer
 * @param {import('./connect.js').TlsOptions} [args.options]
 * @param {import('./connect.js').TlsDeps} [args.deps]
 * @returns {Promise<import('./connect.js').TlsSession>}
 */
export function handshakeTls12({ transport, hostname, verifyPeer, options, deps }: {
    transport: import("./connect.js").ByteDuplex;
    hostname: string;
    verifyPeer: import("./handshake.js").VerifyPeer;
    options?: import("./connect.js").TlsOptions | undefined;
    deps?: import("./connect.js").TlsDeps | undefined;
}): Promise<import("./connect.js").TlsSession>;
/**
 * Continue a TLS 1.2 handshake from the ServerHello.
 * @param {import('./handshake.js').HandshakeContext} ctx
 * @returns {Promise<import('./connect.js').TlsSession>}
 */
export function continueTls12(ctx: import("./handshake.js").HandshakeContext): Promise<import("./connect.js").TlsSession>;
