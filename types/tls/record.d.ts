/**
 * A complete handshake message off the wire (`raw` includes the 4-byte header).
 * @typedef {object} HandshakeMessage
 * @property {number} type
 * @property {Uint8Array} body
 * @property {Uint8Array} raw
 */
/**
 * Keys for one direction: TLS 1.3 traffic `secret` or raw `key`+`iv`.
 * @typedef {{ cipher: number, secret?: Uint8Array, key?: Uint8Array, iv?: Uint8Array }} DirectionKeys
 */
/**
 * One direction's live protection state.
 * @typedef {null | { aead: import('./aead.js').Aead, seq: number, cipher: number,
 *   hash: import('./keyschedule.js').ScheduleHash,
 *   secret: Uint8Array | null }} DirectionState
 */
/**
 * @typedef {object} RecordLayerOptions
 * @property {number} [maxHandshakeMessage] per-message cap (default 128 KiB)
 * @property {number} [maxKeyUpdates] received KeyUpdates cap (default 32)
 * @property {number} [maxSessionTickets] received NewSessionTickets cap (default 16)
 * @property {number} [shutdownGraceMs] courtesy alert/FIN deadline in ms (default 2000)
 * @property {number} [pullBytes] ByteReader BYOB pull size
 * @property {boolean} [allowCompatCcs] whether TLS 1.3 compat CCS is currently legal (default true)
 * @property {null | ((type: number, length: number) => number)} [padding] extra zero bytes per
 *   record, TLS 1.3 only
 * @property {null | ((msg: HandshakeMessage) => void | Promise<void>)} [onPostHandshake]
 *   NewSessionTicket consumer
 * @property {null | { chacha20?: import('./aead.js').AeadOptions['impl'] }} [aeadImpls] injected
 *   AEAD implementations by name
 */
export class RecordLayer {
    /**
     * @param {import('./connect.js').ByteDuplex} duplex ciphertext transport
     * @param {RecordLayerOptions} [opts]
     */
    constructor({ readable, writable }: import("./connect.js").ByteDuplex, opts?: RecordLayerOptions);
    /** @private */
    private _r;
    /** @private */
    private _w;
    /** @private */
    private _maxHandshakeMessage;
    /** @private */
    private _maxKeyUpdates;
    /** @private */
    private _maxSessionTickets;
    /** @private */
    private _shutdownGraceMs;
    /** @private */
    private _padding;
    /** @private */
    private _onPostHandshake;
    /** @private */
    private _aeadImpls;
    /** @private */
    private _allowCompatCcs;
    /** @private */
    private _version;
    /** @private @type {DirectionState} */
    private _send;
    /** @private @type {DirectionState} */
    private _recv;
    /** @private @type {Uint8Array[]} */
    private _hsChunks;
    /** @private */
    private _hsLen;
    /** @private @type {{ type: number, len: number } | null} */
    private _hsHeader;
    /** @private */
    private _handshakeComplete;
    /** @private */
    private _closedByPeer;
    /** @private */
    private _closedLocally;
    /** @private @type {TlsError | null} */
    private _fatal;
    /** @private */
    private _anyRecordWritten;
    /** @private */
    private _reading;
    /** @private */
    private _writeChain;
    /** @private @type {Uint8Array | null} */
    private _sendScratch;
    /** @private */
    private _ignoredCcs;
    /** @private */
    private _ignoredAlerts;
    /** @private */
    private _emptyStreak;
    /** @private */
    private _keyUpdatesReceived;
    /** @private */
    private _sessionTicketsReceived;
    /**
     * Pin the negotiated version (`TLS12` or `TLS13`) before keys are installed.
     * @param {number} version
     */
    setVersion(version: number): void;
    /**
     * Control whether TLS 1.3 middlebox-compatibility CCS records are accepted mid-handshake.
     * @param {boolean} allow
     */
    setAllowCompatCcs(allow: boolean): void;
    get version(): number;
    get handshakeComplete(): boolean;
    /** Called by the handshake driver after Finished to gate CCS and KeyUpdate. */
    markHandshakeComplete(): void;
    /**
     * Install or replace the NewSessionTicket consumer.
     * @param {null | ((msg: HandshakeMessage) => void | Promise<void>)} fn
     */
    setPostHandshake(fn: null | ((msg: HandshakeMessage) => void | Promise<void>)): void;
    /**
     * Install send-direction protection and reset the send sequence counter.
     * @param {DirectionKeys} keys
     * @returns {Promise<void>}
     */
    setSendKeys({ cipher, secret, key, iv }: DirectionKeys): Promise<void>;
    /**
     * Install receive-direction protection. Refuses if a handshake message spans the key change.
     * @param {DirectionKeys} keys
     * @returns {Promise<void>}
     */
    setReceiveKeys({ cipher, secret, key, iv }: DirectionKeys): Promise<void>;
    /**
     * @private
     * @param {DirectionKeys} keys
     * @returns {Promise<NonNullable<DirectionState>>}
     */
    private _makeState;
    /**
     * @private
     * @param {number} cipher
     * @returns {import('./aead.js').AeadOptions['impl'] | null}
     */
    private _implFor;
    /**
     * Next handshake message during the handshake phase (or `{ ccs: true }` in TLS 1.2, or `null`
     * on peer `close_notify`).
     * @returns {Promise<HandshakeMessage | { ccs: true } | null>}
     */
    nextHandshakeMessage(): Promise<HandshakeMessage | {
        ccs: true;
    } | null>;
    /**
     * Next application data chunk, or null at clean close_notify EOF.
     * @returns {Promise<Uint8Array | null>}
     */
    readAppData(): Promise<Uint8Array | null>;
    /**
     * @private
     * @template T
     * @param {() => Promise<T>} fn
     * @returns {Promise<T>}
     */
    private _guardedRead;
    /**
     * @private
     * @returns {Promise<{ kind: 'close' } | { kind: 'ccs' } | { kind: 'data', bytes: Uint8Array }
     *   | { kind: 'handshake', msgType: number, body: Uint8Array, raw: Uint8Array }>}
     */
    private _nextEvent;
    /**
     * @private
     * @returns {{ kind: 'handshake', msgType: number, body: Uint8Array, raw: Uint8Array } | null}
     */
    private _takeHandshakeMessage;
    /**
     * @private
     * @returns {Promise<{ type: number, data: Uint8Array } | null>}
     */
    private _nextPlaintextRecord;
    /**
     * @private
     * @param {Uint8Array} data
     * @returns {'close' | 'ignored'}
     */
    private _handleAlert;
    /**
     * @private
     * @param {{ msgType: number, body: Uint8Array, raw: Uint8Array }} msg
     */
    private _postHandshakeMessage;
    /**
     * Write one or more complete handshake messages, coalescing and fragmenting at 2^14.
     * @param {Uint8Array | Uint8Array[]} messages
     */
    writeHandshake(messages: Uint8Array | Uint8Array[]): Promise<void>;
    /**
     * Write application data, fragmented to MAX_PLAINTEXT.
     * @param {Uint8Array} bytes
     * @returns {Promise<void>}
     */
    writeAppData(bytes: Uint8Array): Promise<void>;
    /** Write the one-byte plaintext ChangeCipherSpec record. */
    writeChangeCipherSpec(): Promise<void>;
    /**
     * Initiate a TLS 1.3 KeyUpdate and rotate our send keys.
     * @param {{ requestPeer?: boolean }} [opts]
     * @returns {Promise<void>}
     */
    updateKeys({ requestPeer }?: {
        requestPeer?: boolean;
    }): Promise<void>;
    /**
     * @param {number} level `ALERT_LEVEL.warning` (1) or `ALERT_LEVEL.fatal` (2)
     * @param {number} desc alert description byte
     * @returns {Promise<void>}
     */
    sendAlert(level: number, desc: number): Promise<void>;
    /** Clean shutdown: close_notify, then close the transport write side. */
    close(): Promise<void>;
    /**
     * Bounded shutdown: send courtesy alert + close transport within `_shutdownGraceMs`.
     * @private
     * @param {number} level
     * @param {number} desc
     */
    private _shutdown;
    /**
     * Abort: send a fatal alert naming why, then close.
     * @param {number} [desc]
     * @returns {Promise<void>}
     */
    abort(desc?: number): Promise<void>;
    /**
     * Application-data face of the connection as a lazy {readable, writable} pair.
     * @returns {import('./connect.js').ByteDuplex}
     */
    plaintextDuplex(): import("./connect.js").ByteDuplex;
    /** @private */
    private _assertWritable;
    /**
     * @private
     * @template T
     * @param {() => Promise<T>} fn
     * @returns {Promise<T>}
     */
    private _enqueueWrite;
    /**
     * @private
     * @param {number} type
     * @param {Uint8Array} bytes
     */
    private _writeFragmented;
    /**
     * Encrypt-and-frame one fragment. Runs exclusively inside the serialized write chain.
     * @private
     * @param {number} type
     * @param {Uint8Array} chunk
     */
    private _emit;
    /**
     * Frame one record with its 5-byte header in a single buffer allocation.
     * @private
     * @param {number} type
     * @param {Uint8Array} body
     */
    private _writeRecord;
    /** @private */
    private _rotateSend;
    /**
     * Record the first fatal error, send a best-effort alert, and throw.
     * @private
     * @param {string} code
     * @param {string} message
     * @param {Record<string, unknown>} [detail]
     * @param {number} [alertDesc]
     * @returns {never}
     */
    private _fail;
    /**
     * @private
     * @param {number} desc
     */
    private _sendAlertBestEffort;
}
/**
 * A complete handshake message off the wire (`raw` includes the 4-byte header).
 */
export type HandshakeMessage = {
    type: number;
    body: Uint8Array;
    raw: Uint8Array;
};
/**
 * Keys for one direction: TLS 1.3 traffic `secret` or raw `key`+`iv`.
 */
export type DirectionKeys = {
    cipher: number;
    secret?: Uint8Array;
    key?: Uint8Array;
    iv?: Uint8Array;
};
/**
 * One direction's live protection state.
 */
export type DirectionState = null | {
    aead: import("./aead.js").Aead;
    seq: number;
    cipher: number;
    hash: import("./keyschedule.js").ScheduleHash;
    secret: Uint8Array | null;
};
export type RecordLayerOptions = {
    /**
     * per-message cap (default 128 KiB)
     */
    maxHandshakeMessage?: number | undefined;
    /**
     * received KeyUpdates cap (default 32)
     */
    maxKeyUpdates?: number | undefined;
    /**
     * received NewSessionTickets cap (default 16)
     */
    maxSessionTickets?: number | undefined;
    /**
     * courtesy alert/FIN deadline in ms (default 2000)
     */
    shutdownGraceMs?: number | undefined;
    /**
     * ByteReader BYOB pull size
     */
    pullBytes?: number | undefined;
    /**
     * whether TLS 1.3 compat CCS is currently legal (default true)
     */
    allowCompatCcs?: boolean | undefined;
    /**
     * extra zero bytes per
     * record, TLS 1.3 only
     */
    padding?: ((type: number, length: number) => number) | null | undefined;
    /**
     * NewSessionTicket consumer
     */
    onPostHandshake?: ((msg: HandshakeMessage) => void | Promise<void>) | null | undefined;
    /**
     * injected
     * AEAD implementations by name
     */
    aeadImpls?: {
        chacha20?: import("./aead.js").AeadOptions["impl"];
    } | null | undefined;
};
