/**
 * Demand a specific handshake message, turning close, unexpected CCS, HelloRequest, or wrong type
 * into typed errors.
 * @private
 * @param {import('./record.js').HandshakeMessage | { ccs: true } | null} msg
 * @param {number} type
 * @param {string} where
 * @param {{ onHelloRequest?: (() => never) | null }} [opts]
 * @returns {import('./record.js').HandshakeMessage}
 */
export function expectHandshakeMessage(msg: import("./record.js").HandshakeMessage | {
    ccs: true;
} | null, type: number, where: string, { onHelloRequest }?: {
    onHelloRequest?: (() => never) | null;
}): import("./record.js").HandshakeMessage;
/**
 * Invoke `verifyPeer` and extract the validated leaf SPKI DER.
 * @private
 * @param {import('./handshake.js').VerifyPeer} verifyPeer
 * @param {Uint8Array[]} chain
 * @param {string} hostname
 * @param {Uint8Array | null} ocspResponse
 * @returns {Promise<{ peer: { spki: { spkiDer: Uint8Array } }, spki: Uint8Array }>}
 */
export function verifyPeerSpki(verifyPeer: import("./handshake.js").VerifyPeer, chain: Uint8Array[], hostname: string, ocspResponse: Uint8Array | null): Promise<{
    peer: {
        spki: {
            spkiDer: Uint8Array;
        };
    };
    spki: Uint8Array;
}>;
/**
 * Wrap a completed RecordLayer in a lazy-duplex TlsSession object.
 * @private
 * @param {import('./record.js').RecordLayer} record
 * @param {object} peer
 * @param {import('./connect.js').TlsSessionInfo} info
 * @returns {import('./connect.js').TlsSession}
 */
export function createTlsSession(record: import("./record.js").RecordLayer, peer: object, info: import("./connect.js").TlsSessionInfo): import("./connect.js").TlsSession;
/**
 * Build a ClientHello and compute/patch its PSK binder when `pskOffer` is present.
 * @private
 * @param {Omit<ClientHelloOptions, 'psk'>} helloOpts
 * @param {import('./handshake.js').OfferedPsk | null} pskOffer
 * @param {import('./transcript.js').Transcript | null} [transcript]
 * @returns {Promise<ClientHello>}
 */
export function buildClientHelloWithPsk(helloOpts: Omit<ClientHelloOptions, "psk">, pskOffer: import("./handshake.js").OfferedPsk | null, transcript?: import("./transcript.js").Transcript | null): Promise<ClientHello>;
/**
 * Ephemeral key share: public wire bytes + private key.
 * @typedef {object} KeyShare
 * @property {number} group
 * @property {Uint8Array} keyExchange
 * @property {CryptoKey | import('./hybrid.js').HybridPrivate} privateKey
 */
/**
 * Generate an ephemeral key share for one group (classical WebCrypto or injected hybrid).
 * @param {number} group
 * @param {import('./connect.js').TlsDeps} [deps]
 * @returns {Promise<KeyShare>}
 */
export function generateKeyShare(group: number, deps?: import("./connect.js").TlsDeps): Promise<KeyShare>;
/**
 * Derive an ECDH/X25519 or X25519MLKEM768 shared secret.
 * @param {number} group
 * @param {CryptoKey | import('./hybrid.js').HybridPrivate} privateKey
 * @param {Uint8Array} peerKey
 * @param {import('./connect.js').TlsDeps} [deps]
 * @returns {Promise<Uint8Array>}
 */
export function deriveSharedSecret(group: number, privateKey: CryptoKey | import("./hybrid.js").HybridPrivate, peerKey: Uint8Array, deps?: import("./connect.js").TlsDeps): Promise<Uint8Array>;
/**
 * Build a ClientHello handshake message and offer metadata.
 * @param {ClientHelloOptions} opts
 * @returns {ClientHello}
 */
export function buildClientHello({ hostname, keyShares, random, legacySessionId, ciphers, groups, sigSchemes, alpn, versions, extensionOrder, extraExtensions, omitExtensions, psk, grease, randomBytes, }: ClientHelloOptions): ClientHello;
/**
 * Patch the computed PSK binder over the zero placeholder emitted by `buildClientHello`.
 * @param {ClientHello} hello
 * @param {Uint8Array} binder
 */
export function setPskBinder(hello: ClientHello, binder: Uint8Array): void;
/**
 * @typedef {object} ServerHello
 * @property {number} legacyVersion
 * @property {Uint8Array} random
 * @property {Uint8Array} legacySessionIdEcho
 * @property {number} cipherSuite
 * @property {Map<number, Uint8Array>} extensions
 * @property {boolean} isHelloRetryRequest
 */
/**
 * @param {Uint8Array} body
 * @returns {ServerHello}
 */
export function parseServerHello(body: Uint8Array): ServerHello;
/**
 * Decide the negotiated version and enforce RFC 8446 s4.1.3 downgrade guards.
 * @param {ServerHello} serverHello
 * @param {{ offeredVersions: number[] }} offer
 * @returns {number}
 */
export function negotiateVersion(serverHello: ServerHello, { offeredVersions }: {
    offeredVersions: number[];
}): number;
/**
 * Validate the server's chosen cipher suite against the offer, version family, and GREASE rules.
 * @param {ServerHello} serverHello
 * @param {{ offeredCiphers: number[], version: number }} offer
 * @returns {{ suite: number, params: import('./constants.js').CipherParams }}
 */
export function negotiateCipher(serverHello: ServerHello, { offeredCiphers, version }: {
    offeredCiphers: number[];
    version: number;
}): {
    suite: number;
    params: import("./constants.js").CipherParams;
};
/**
 * RFC 8446 s4.1.3: verify legacy_session_id_echo matches ClientHello.legacy_session_id.
 * @param {ServerHello} serverHello
 * @param {Uint8Array} legacySessionId
 */
export function checkSessionIdEcho(serverHello: ServerHello, legacySessionId: Uint8Array): void;
/**
 * Validate echoed server_name has empty extension_data (RFC 6066 s3).
 * @private
 * @param {Map<number, Uint8Array>} extensions
 * @param {string} where
 */
export function checkServerNameEcho(extensions: Map<number, Uint8Array>, where: string): void;
/**
 * Extract the server's key_share and pair it with our matching private key.
 * @param {ServerHello} serverHello
 * @param {KeyShare[]} keyShares
 * @returns {{ group: number, keyExchange: Uint8Array, privateKey: KeyShare['privateKey'] }}
 */
export function selectServerKeyShare(serverHello: ServerHello, keyShares: KeyShare[]): {
    group: number;
    keyExchange: Uint8Array;
    privateKey: KeyShare["privateKey"];
};
/**
 * Parse HelloRetryRequest key_share and optional cookie.
 * @param {ServerHello} serverHello
 * @param {{ offeredGroups: number[] }} offer
 * @returns {{ group: number, cookie: Uint8Array | null }}
 */
export function parseHelloRetryRequest(serverHello: ServerHello, { offeredGroups }: {
    offeredGroups: number[];
}): {
    group: number;
    cookie: Uint8Array | null;
};
/**
 * Parse NewSessionTicket (RFC 8446 s4.6.1). Unrecognized extensions are ignored per s4.6.1.
 * @param {Uint8Array} body
 * @returns {{ lifetimeSec: number, ageAdd: number, nonce: Uint8Array, ticket: Uint8Array,
 *   maxEarlyDataSize: number | null }}
 */
export function parseNewSessionTicket(body: Uint8Array): {
    lifetimeSec: number;
    ageAdd: number;
    nonce: Uint8Array;
    ticket: Uint8Array;
    maxEarlyDataSize: number | null;
};
/**
 * Parse CertificateRequest (RFC 8446 s4.3.2).
 * @private
 * @param {Uint8Array} body
 * @returns {{ context: Uint8Array, extensions: Map<number, Uint8Array> }}
 */
export function parseCertificateRequest13(body: Uint8Array): {
    context: Uint8Array;
    extensions: Map<number, Uint8Array>;
};
/**
 * Parse CertificateStatus (RFC 6066 s8): status_type ocsp(1) || OCSPResponse<1..2^24-1>.
 * @param {Uint8Array} body
 * @param {string} where
 * @returns {Uint8Array}
 */
export function parseCertificateStatus(body: Uint8Array, where: string): Uint8Array;
/**
 * Parse TLS 1.3 Certificate (RFC 8446 s4.4.2), policing per-entry extensions and extracting any
 * leaf OCSP staple.
 * @param {Uint8Array} body
 * @param {{ offeredExtensions?: Set<number> }} [opts]
 * @returns {{ chain: Uint8Array[], ocspResponse: Uint8Array | null }}
 */
export function parseCertificate13(body: Uint8Array, { offeredExtensions }?: {
    offeredExtensions?: Set<number>;
}): {
    chain: Uint8Array[];
    ocspResponse: Uint8Array | null;
};
/**
 * Parse TLS 1.2 Certificate (RFC 5246 s7.4.2).
 * @param {Uint8Array} body
 * @returns {Uint8Array[]}
 */
export function parseCertificate12(body: Uint8Array): Uint8Array[];
/**
 * @param {Uint8Array} body
 * @returns {{ algorithm: number, signature: Uint8Array }}
 */
export function parseCertificateVerify(body: Uint8Array): {
    algorithm: number;
    signature: Uint8Array;
};
/**
 * RFC 8446 s4.4.3 CertificateVerify signed content.
 * @param {Uint8Array} transcriptHash
 * @param {boolean} [isServer]
 * @returns {Uint8Array}
 */
export function certificateVerifyContent(transcriptHash: Uint8Array, isServer?: boolean): Uint8Array;
/**
 * Verify a handshake signature against the validated leaf's SPKI using WebCrypto.
 * @param {object} args
 * @param {number} args.scheme
 * @param {Uint8Array} args.spki
 * @param {Uint8Array} args.signature
 * @param {Uint8Array} args.content
 * @returns {Promise<true>}
 */
export function verifyHandshakeSignature({ scheme, spki, signature, content }: {
    scheme: number;
    spki: Uint8Array;
    signature: Uint8Array;
    content: Uint8Array;
}): Promise<true>;
/**
 * Parse TLS 1.2 named-curve ECDHE ServerKeyExchange (RFC 8422 s5.4).
 * @param {Uint8Array} body
 * @returns {{ group: number, publicKey: Uint8Array, signatureAlgorithm: number,
 *   signature: Uint8Array, signedParams: Uint8Array }}
 */
export function parseServerKeyExchangeEcdhe(body: Uint8Array): {
    group: number;
    publicKey: Uint8Array;
    signatureAlgorithm: number;
    signature: Uint8Array;
    signedParams: Uint8Array;
};
/**
 * TLS 1.2 ServerKeyExchange signed payload: client_random || server_random || ServerECDHParams.
 * @param {Uint8Array} clientRandom
 * @param {Uint8Array} serverRandom
 * @param {Uint8Array} signedParams
 * @returns {Uint8Array}
 */
export function serverKeyExchangeContent(clientRandom: Uint8Array, serverRandom: Uint8Array, signedParams: Uint8Array): Uint8Array;
/**
 * @param {Uint8Array} publicKey
 * @returns {Uint8Array}
 */
export function buildClientKeyExchange(publicKey: Uint8Array): Uint8Array;
/**
 * @param {Uint8Array} verifyData
 * @returns {Uint8Array}
 */
export function buildFinished(verifyData: Uint8Array): Uint8Array;
/**
 * Constant-time Finished verify_data comparison.
 * @param {Uint8Array} received
 * @param {Uint8Array} expected
 * @returns {true}
 */
export function checkFinished(received: Uint8Array, expected: Uint8Array): true;
/**
 * Validate negotiated ALPN protocol against offered list.
 * @param {Map<number, Uint8Array>} extensions
 * @param {string[]} offeredAlpn
 * @param {string} where
 * @returns {string | null}
 */
export function checkAlpn(extensions: Map<number, Uint8Array>, offeredAlpn: string[], where: string): string | null;
export function describeHandshakeType(t: number): string;
/**
 * @typedef {object} ClientHelloOptions
 * @property {string} hostname SNI, omitted for IP literals
 * @property {Array<{ group: number, keyExchange: Uint8Array }>} keyShares
 * @property {Uint8Array} [random]
 * @property {Uint8Array} [legacySessionId]
 * @property {number[]} [ciphers]
 * @property {number[]} [groups]
 * @property {number[]} [sigSchemes]
 * @property {string[]} [alpn]
 * @property {number[]} [versions]
 * @property {readonly number[] | 'shuffle'} [extensionOrder]
 * @property {Uint8Array[]} [extraExtensions]
 * @property {number[]} [omitExtensions]
 * @property {boolean | number} [grease]
 * @property {{ identity: Uint8Array, obfuscatedTicketAge: number, binderLen: number } | null} [psk]
 * @property {(n: number) => Uint8Array} [randomBytes]
 */
/**
 * Built ClientHello plus offer metadata needed to police the server's response and reproduce
 * GREASE/order across a HelloRetryRequest.
 * @typedef {object} ClientHello
 * @property {Uint8Array} message
 * @property {Uint8Array} clientRandom
 * @property {Uint8Array} legacySessionId
 * @property {number[]} offeredCiphers
 * @property {number[]} offeredGroups
 * @property {number[]} offeredSigSchemes
 * @property {Set<number>} offeredExtensions
 * @property {string[]} offeredAlpn
 * @property {number | false} greaseSeed
 * @property {number[]} emittedExtensionOrder
 * @property {number} [binderOffset]
 * @property {number} [truncatedLength]
 */
/** `extensionOrder: SHUFFLE_EXTENSIONS` shuffles middle extensions like Chromium. */
export const SHUFFLE_EXTENSIONS: "shuffle";
/** curl 8.21.0 / OpenSSL 3.6.3 captured extension order. */
export const CURL_EXTENSION_ORDER: readonly number[];
export { GROUP_PARAMS };
/**
 * Ephemeral key share: public wire bytes + private key.
 */
export type KeyShare = {
    group: number;
    keyExchange: Uint8Array;
    privateKey: CryptoKey | import("./hybrid.js").HybridPrivate;
};
export type ServerHello = {
    legacyVersion: number;
    random: Uint8Array;
    legacySessionIdEcho: Uint8Array;
    cipherSuite: number;
    extensions: Map<number, Uint8Array>;
    isHelloRetryRequest: boolean;
};
export type ClientHelloOptions = {
    /**
     * SNI, omitted for IP literals
     */
    hostname: string;
    keyShares: Array<{
        group: number;
        keyExchange: Uint8Array;
    }>;
    random?: Uint8Array<ArrayBufferLike> | undefined;
    legacySessionId?: Uint8Array<ArrayBufferLike> | undefined;
    ciphers?: number[] | undefined;
    groups?: number[] | undefined;
    sigSchemes?: number[] | undefined;
    alpn?: string[] | undefined;
    versions?: number[] | undefined;
    extensionOrder?: readonly number[] | "shuffle" | undefined;
    extraExtensions?: Uint8Array<ArrayBufferLike>[] | undefined;
    omitExtensions?: number[] | undefined;
    grease?: number | boolean | undefined;
    psk?: {
        identity: Uint8Array;
        obfuscatedTicketAge: number;
        binderLen: number;
    } | null | undefined;
    randomBytes?: ((n: number) => Uint8Array) | undefined;
};
/**
 * Built ClientHello plus offer metadata needed to police the server's response and reproduce
 * GREASE/order across a HelloRetryRequest.
 */
export type ClientHello = {
    message: Uint8Array;
    clientRandom: Uint8Array;
    legacySessionId: Uint8Array;
    offeredCiphers: number[];
    offeredGroups: number[];
    offeredSigSchemes: number[];
    offeredExtensions: Set<number>;
    offeredAlpn: string[];
    greaseSeed: number | false;
    emittedExtensionOrder: number[];
    binderOffset?: number | undefined;
    truncatedLength?: number | undefined;
};
import { GROUP_PARAMS } from './constants.js';
