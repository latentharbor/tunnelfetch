/**
 * A byte duplex: what every layer in this package consumes and produces.
 * @typedef {{ readable: ReadableStream<Uint8Array>,
 *             writable: WritableStream<Uint8Array> }} ByteDuplex
 */
/**
 * Handshake configuration options.
 * @typedef {object} TlsOptions
 * @property {number[]} [versions] versions to offer, from `TLS13` / `TLS12`. Default both.
 * @property {string[]} [alpn] ALPN protocols to offer. Default `['http/1.1']`.
 * @property {number[]} [groups] supported_groups, in preference order.
 * @property {number[]} [offerGroups] groups to send an actual key_share for.
 * @property {number[]} [ciphers] cipher suites to offer, in preference order.
 * @property {number[]} [omitExtensions] extension types to omit from ClientHello.
 * @property {boolean} [allowUnperformableCiphers] permit offering unimplemented suites for fingerprint fidelity.
 * @property {Uint8Array[]} [extraExtensions] pre-encoded ClientHello extensions.
 * @property {number[]} [sigSchemes] signature_algorithms to offer, in preference order.
 * @property {boolean | number} [grease] send GREASE (RFC 8701) values; a number seeds deterministically.
 * @property {readonly number[] | 'shuffle'} [extensionOrder] ClientHello extension order or `'shuffle'`.
 * @property {Uint8Array} [clientRandom] fixed ClientHello.random for reproducible handshakes.
 * @property {Uint8Array} [legacySessionId] fixed legacy_session_id (0..32 bytes).
 * @property {boolean} [compatibilityCcs] send middlebox-compatibility ChangeCipherSpec (default true).
 * @property {number} [maxHandshakeMessage] per-message cap.
 * @property {number} [maxKeyUpdates] received KeyUpdates cap.
 * @property {number} [maxTranscriptBytes] cap on buffered handshake transcript.
 * @property {number} [pullBytes] ByteReader BYOB pull size.
 * @property {null | ((type: number, length: number) => number)} [padding] TLS 1.3 record padding policy.
 * @property {number} [shutdownGraceMs] courtesy alert/FIN deadline on close/abort (ms).
 * @property {ResumptionOffer} [psk] resumption PSK to offer (TLS 1.3 only).
 * @property {(ticket: CapturedTicket) => void} [onSessionTicket] NewSessionTicket callback.
 */
/**
 * A resumption PSK ready to offer, as produced by TicketStore.
 * @typedef {object} ResumptionOffer
 * @property {Uint8Array} identity
 * @property {Uint8Array} psk
 * @property {import('./keyschedule.js').ScheduleHash} hash
 * @property {() => number} obfuscatedTicketAge
 * @property {object} [peer]
 */
/**
 * Captured NewSessionTicket reduced to a usable PSK.
 * @typedef {object} CapturedTicket
 * @property {Uint8Array} identity
 * @property {Uint8Array} psk
 * @property {import('./keyschedule.js').ScheduleHash} hash
 * @property {number} cipherSuite
 * @property {number} lifetimeSec
 * @property {number} ageAdd
 * @property {number | null} maxEarlyDataSize
 * @property {string | null} alpnProtocol
 * @property {object} peer
 */
/**
 * Injectable nondeterminism and non-WebCrypto primitives.
 * @typedef {object} TlsDeps
 * @property {(n: number) => Uint8Array} [randomBytes]
 * @property {(algorithm: object, group: number) => Promise<CryptoKeyPair>} [generateKeyPair]
 * @property {{ chacha20?: import('./aead.js').AeadOptions['impl'] }} [aead]
 * @property {{ x25519mlkem768?: import('./hybrid.js').MlKem768 }} [kem]
 */
/**
 * Negotiated TLS session metadata.
 * @typedef {object} TlsSessionInfo
 * @property {number} version
 * @property {number} cipherSuite
 * @property {number} group
 * @property {string | null} alpnProtocol
 * @property {string} hostname
 * @property {boolean} [certificateRequested]
 * @property {boolean} [extendedMasterSecret]
 * @property {boolean} [resumed]
 */
/**
 * Live TLS session: plaintext duplex plus negotiated metadata.
 * @typedef {object} TlsSession
 * @property {ReadableStream<Uint8Array>} readable
 * @property {WritableStream<Uint8Array>} writable
 * @property {import('./record.js').RecordLayer} record
 * @property {object} peer
 * @property {TlsSessionInfo} info
 * @property {() => Promise<void>} close
 */
/**
 * Run a TLS handshake over a byte duplex, negotiating TLS 1.3 or TLS 1.2.
 * @param {object} args
 * @param {ByteDuplex} args.transport
 * @param {string} args.hostname
 * @param {import('./handshake.js').VerifyPeer} args.verifyPeer
 * @param {TlsOptions} [args.options]
 * @param {TlsDeps} [args.deps]
 * @returns {Promise<TlsSession>}
 */
export function connectTls({ transport, hostname, verifyPeer, options, deps }: {
    transport: ByteDuplex;
    hostname: string;
    verifyPeer: import("./handshake.js").VerifyPeer;
    options?: TlsOptions | undefined;
    deps?: TlsDeps | undefined;
}): Promise<TlsSession>;
/**
 * A byte duplex: what every layer in this package consumes and produces.
 */
export type ByteDuplex = {
    readable: ReadableStream<Uint8Array>;
    writable: WritableStream<Uint8Array>;
};
/**
 * Handshake configuration options.
 */
export type TlsOptions = {
    /**
     * versions to offer, from `TLS13` / `TLS12`. Default both.
     */
    versions?: number[] | undefined;
    /**
     * ALPN protocols to offer. Default `['http/1.1']`.
     */
    alpn?: string[] | undefined;
    /**
     * supported_groups, in preference order.
     */
    groups?: number[] | undefined;
    /**
     * groups to send an actual key_share for.
     */
    offerGroups?: number[] | undefined;
    /**
     * cipher suites to offer, in preference order.
     */
    ciphers?: number[] | undefined;
    /**
     * extension types to omit from ClientHello.
     */
    omitExtensions?: number[] | undefined;
    /**
     * permit offering unimplemented suites for fingerprint fidelity.
     */
    allowUnperformableCiphers?: boolean | undefined;
    /**
     * pre-encoded ClientHello extensions.
     */
    extraExtensions?: Uint8Array<ArrayBufferLike>[] | undefined;
    /**
     * signature_algorithms to offer, in preference order.
     */
    sigSchemes?: number[] | undefined;
    /**
     * send GREASE (RFC 8701) values; a number seeds deterministically.
     */
    grease?: number | boolean | undefined;
    /**
     * ClientHello extension order or `'shuffle'`.
     */
    extensionOrder?: readonly number[] | "shuffle" | undefined;
    /**
     * fixed ClientHello.random for reproducible handshakes.
     */
    clientRandom?: Uint8Array<ArrayBufferLike> | undefined;
    /**
     * fixed legacy_session_id (0..32 bytes).
     */
    legacySessionId?: Uint8Array<ArrayBufferLike> | undefined;
    /**
     * send middlebox-compatibility ChangeCipherSpec (default true).
     */
    compatibilityCcs?: boolean | undefined;
    /**
     * per-message cap.
     */
    maxHandshakeMessage?: number | undefined;
    /**
     * received KeyUpdates cap.
     */
    maxKeyUpdates?: number | undefined;
    /**
     * cap on buffered handshake transcript.
     */
    maxTranscriptBytes?: number | undefined;
    /**
     * ByteReader BYOB pull size.
     */
    pullBytes?: number | undefined;
    /**
     * TLS 1.3 record padding policy.
     */
    padding?: ((type: number, length: number) => number) | null | undefined;
    /**
     * courtesy alert/FIN deadline on close/abort (ms).
     */
    shutdownGraceMs?: number | undefined;
    /**
     * resumption PSK to offer (TLS 1.3 only).
     */
    psk?: ResumptionOffer | undefined;
    /**
     * NewSessionTicket callback.
     */
    onSessionTicket?: ((ticket: CapturedTicket) => void) | undefined;
};
/**
 * A resumption PSK ready to offer, as produced by TicketStore.
 */
export type ResumptionOffer = {
    identity: Uint8Array;
    psk: Uint8Array;
    hash: import("./keyschedule.js").ScheduleHash;
    obfuscatedTicketAge: () => number;
    peer?: object | undefined;
};
/**
 * Captured NewSessionTicket reduced to a usable PSK.
 */
export type CapturedTicket = {
    identity: Uint8Array;
    psk: Uint8Array;
    hash: import("./keyschedule.js").ScheduleHash;
    cipherSuite: number;
    lifetimeSec: number;
    ageAdd: number;
    maxEarlyDataSize: number | null;
    alpnProtocol: string | null;
    peer: object;
};
/**
 * Injectable nondeterminism and non-WebCrypto primitives.
 */
export type TlsDeps = {
    randomBytes?: ((n: number) => Uint8Array) | undefined;
    generateKeyPair?: ((algorithm: object, group: number) => Promise<CryptoKeyPair>) | undefined;
    aead?: {
        chacha20?: import("./aead.js").AeadOptions["impl"];
    } | undefined;
    kem?: {
        x25519mlkem768?: import("./hybrid.js").MlKem768;
    } | undefined;
};
/**
 * Negotiated TLS session metadata.
 */
export type TlsSessionInfo = {
    version: number;
    cipherSuite: number;
    group: number;
    alpnProtocol: string | null;
    hostname: string;
    certificateRequested?: boolean | undefined;
    extendedMasterSecret?: boolean | undefined;
    resumed?: boolean | undefined;
};
/**
 * Live TLS session: plaintext duplex plus negotiated metadata.
 */
export type TlsSession = {
    readable: ReadableStream<Uint8Array>;
    writable: WritableStream<Uint8Array>;
    record: import("./record.js").RecordLayer;
    peer: object;
    info: TlsSessionInfo;
    close: () => Promise<void>;
};
