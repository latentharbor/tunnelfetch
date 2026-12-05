/**
 * Run a TLS 1.3 handshake over a byte duplex (`options.versions` is pinned to `[TLS13]`).
 * @param {object} args
 * @param {import('./connect.js').ByteDuplex} args.transport
 * @param {string} args.hostname
 * @param {VerifyPeer} args.verifyPeer
 * @param {import('./connect.js').TlsOptions} [args.options]
 * @param {import('./connect.js').TlsDeps} [args.deps]
 * @returns {Promise<import('./connect.js').TlsSession>}
 */
export function handshakeTls13({ transport, hostname, verifyPeer, options, deps }: {
    transport: import("./connect.js").ByteDuplex;
    hostname: string;
    verifyPeer: VerifyPeer;
    options?: import("./connect.js").TlsOptions | undefined;
    deps?: import("./connect.js").TlsDeps | undefined;
}): Promise<import("./connect.js").TlsSession>;
/**
 * Continue a TLS 1.3 handshake from the first ServerHello or HelloRetryRequest.
 * @param {HandshakeContext} ctx
 * @returns {Promise<import('./connect.js').TlsSession>}
 */
export function continueTls13(ctx: HandshakeContext): Promise<import("./connect.js").TlsSession>;
/** Default key_share offer: X25519 only (HRR recovers any other group). */
export const DEFAULT_OFFER_GROUPS: number[];
/**
 * Injected peer trust verifier. Must throw to reject; resolves with the validated leaf SPKI.
 */
export type VerifyPeer = (chain: Uint8Array[], hostname: string, details?: {
    ocspResponse: Uint8Array | null;
}) => Promise<{
    spki: {
        spkiDer: Uint8Array;
    };
}>;
/**
 * Shared handshake context passed from connect.js to continueTls13 / continueTls12.
 */
export type HandshakeContext = {
    record: import("./record.js").RecordLayer;
    transcript: import("./transcript.js").Transcript;
    hello: import("./handshake-messages.js").ClientHello;
    serverHello: import("./handshake-messages.js").ServerHello;
    rawServerHello: Uint8Array;
    suite: number;
    params: import("./constants.js").CipherParams;
    hostname: string;
    verifyPeer: VerifyPeer;
    options: import("./connect.js").TlsOptions;
    deps: import("./connect.js").TlsDeps;
    offer: {
        versions: number[];
        ciphers: number[];
        groups: number[];
        offerGroups: number[];
        alpn: string[];
        keyShares: import("./handshake-messages.js").KeyShare[];
        psk: OfferedPsk | null;
    };
};
/**
 * Prepared resumption PSK offer with pre-derived Early Secret and binder key.
 */
export type OfferedPsk = {
    identity: Uint8Array;
    psk: Uint8Array;
    hash: import("./keyschedule.js").ScheduleHash;
    obfuscatedTicketAge: () => number;
    peer: object | null;
    earlySecret: Uint8Array;
    binderKey: Uint8Array;
    binderLen: number;
};
