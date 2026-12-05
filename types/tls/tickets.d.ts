export class TicketStore {
    /**
     * @param {object} [opts]
     * @param {number} [opts.maxPerKey] tickets retained per key (default 2)
     * @param {number} [opts.maxKeys] maximum distinct keys held with LRU eviction (default 256)
     * @param {() => number} [opts.now] epoch-ms clock source, injectable for tests
     */
    constructor({ maxPerKey, maxKeys, now }?: {
        maxPerKey?: number | undefined;
        maxKeys?: number | undefined;
        now?: (() => number) | undefined;
    });
    /** @private @type {Map<string, Array<StoredTicket>>} */
    private _byKey;
    /** @private */
    private _maxPerKey;
    /** @private */
    private _maxKeys;
    /** @private */
    private _now;
    /**
     * @typedef {object} StoredTicket
     * @property {Uint8Array} identity
     * @property {Uint8Array} psk
     * @property {import('./keyschedule.js').ScheduleHash} hash
     * @property {number} ageAdd
     * @property {number} lifetimeMs
     * @property {number} receivedAtMs
     * @property {object} peer
     * @property {number} cipherSuite
     */
    /** Total tickets currently held. */
    get size(): number;
    /**
     * Store a captured ticket under `key`. Returns whether it was retained.
     * @param {string} key pool key binding host, proxy, trust policy, and TLS options
     * @param {import('./connect.js').CapturedTicket} captured
     * @returns {boolean}
     */
    put(key: string, captured: import("./connect.js").CapturedTicket): boolean;
    /**
     * Take the freshest unexpired ticket for `key` (single-use), or null.
     * @param {string} key
     * @returns {import('./connect.js').ResumptionOffer | null}
     */
    take(key: string): import("./connect.js").ResumptionOffer | null;
    /** Drop all stored tickets. */
    clear(): void;
}
