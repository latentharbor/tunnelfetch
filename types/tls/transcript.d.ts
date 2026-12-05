export class Transcript {
    /**
     * @param {import('./keyschedule.js').ScheduleHash} hash
     * @param {{ maxBytes?: number }} [opts] transcript buffer cap (default 1 MiB)
     */
    constructor(hash: import("./keyschedule.js").ScheduleHash, { maxBytes }?: {
        maxBytes?: number;
    });
    /** @private */
    private _hash;
    /** @private @type {Uint8Array[]} */
    private _chunks;
    /** @private */
    private _len;
    /** @private */
    private _maxBytes;
    /** @private @type {Uint8Array | null} */
    private _cached;
    get bytesBuffered(): number;
    /**
     * Append raw handshake message bytes (including the 4-byte message header).
     * @param {Uint8Array} bytes
     */
    update(bytes: Uint8Array): void;
    /**
     * Digest of all messages appended so far (cached until the next update).
     * @returns {Promise<Uint8Array>}
     */
    hash(): Promise<Uint8Array>;
    /**
     * Digest of everything appended so far plus `extra`, without appending `extra`.
     * @param {Uint8Array} extra
     * @returns {Promise<Uint8Array>}
     */
    hashWith(extra: Uint8Array): Promise<Uint8Array>;
    /**
     * HelloRetryRequest transcript substitution (RFC 8446 s4.4.1):
     * `message_hash(0xFE) || uint24 Hash.length || Hash(ClientHello1)`.
     * @returns {Promise<void>}
     */
    replaceWithMessageHash(): Promise<void>;
}
