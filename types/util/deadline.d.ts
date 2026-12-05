/**
 * Wrap a body stream so every chunk touches the idle deadline and aborts surface as TimeoutError.
 * @param {ReadableStream<Uint8Array>} source
 * @param {DeadlineController} deadlines
 * @returns {ReadableStream<Uint8Array>}
 */
export function withIdleDeadline(source: ReadableStream<Uint8Array>, deadlines: DeadlineController): ReadableStream<Uint8Array>;
/**
 * One-shot deadline for a promise without a stream behind it.
 * @template T
 * @param {Promise<T>} promise
 * @param {number} ms
 * @param {string} code
 * @param {string} what
 * @param {{ setTimer?: typeof setTimeout, clearTimer?: typeof clearTimeout }} [env]
 * @returns {Promise<T>}
 */
export function withDeadline<T>(promise: Promise<T>, ms: number, code: string, what: string, env?: {
    setTimer?: typeof setTimeout;
    clearTimer?: typeof clearTimeout;
}): Promise<T>;
/**
 * @typedef {object} DeadlineOptions
 * @property {number} [connectMs]    TCP connect (and proxy handshake) must complete within this
 * @property {number} [handshakeMs]  TLS handshake must complete within this
 * @property {number} [headersMs]    response status line + headers must arrive within this
 * @property {number} [idleMs]       maximum gap between body chunks
 * @property {number} [totalMs]      hard ceiling on the whole request; 0 disables it
 */
export const DEFAULT_DEADLINES: Readonly<{
    connectMs: 10000;
    handshakeMs: 15000;
    headersMs: 30000;
    idleMs: 60000;
    totalMs: 0;
}>;
/**
 * Owns every timer for one request and exposes a single AbortSignal that fires when any elapses.
 */
export class DeadlineController {
    /**
     * @param {DeadlineOptions} [options]
     * @param {{ signal?: AbortSignal, setTimer?: typeof setTimeout, clearTimer?: typeof clearTimeout }} [env]
     */
    constructor(options?: DeadlineOptions, env?: {
        signal?: AbortSignal;
        setTimer?: typeof setTimeout;
        clearTimer?: typeof clearTimeout;
    });
    options: {
        /**
         * TCP connect (and proxy handshake) must complete within this
         */
        connectMs: number;
        /**
         * TLS handshake must complete within this
         */
        handshakeMs: number;
        /**
         * response status line + headers must arrive within this
         */
        headersMs: number;
        /**
         * maximum gap between body chunks
         */
        idleMs: number;
        /**
         * hard ceiling on the whole request; 0 disables it
         */
        totalMs: number;
    };
    /** @private */
    private _customTimer;
    /** @private */
    private _setTimer;
    /** @private */
    private _clearTimer;
    /** @private */
    private _controller;
    /** @private @type {any} */
    private _phaseTimer;
    /** @private @type {string | null} */
    private _phaseName;
    /** @private @type {any} */
    private _idleTimer;
    /** @private */
    private _idleArmedAt;
    /** @private @type {any} */
    private _totalTimer;
    /** @private */
    private _settled;
    /** @private @type {Promise<never> | null} */
    private __abortP;
    /** @type {TimeoutError | null} */
    error: TimeoutError | null;
    /** @private */
    private _onOuterAbort;
    /** @private @type {AbortSignal | null} */
    private _outer;
    get signal(): AbortSignal;
    get aborted(): boolean;
    /** @private @param {AbortSignal} outer */
    private _abortFromOuter;
    /**
     * @private
     * @param {string} code
     * @param {string} phase
     * @param {number} ms
     */
    private _fire;
    /** @private */
    private _clearAll;
    /**
     * Start a bounded phase (`connect`, `handshake`, `headers`). Returns a function that ends it.
     * @param {'connect' | 'handshake' | 'headers'} name
     * @returns {() => void}
     */
    beginPhase(name: "connect" | "handshake" | "headers"): () => void;
    endPhase(): void;
    /** Arm the idle deadline. Call `touch()` as body chunks arrive. */
    beginIdle(): void;
    touch(): void;
    /** Release every timer and outer abort listener. Idempotent. */
    dispose(): void;
    /** @private @returns {Promise<never>} */
    private get _abortPromise();
    /**
     * Reject as soon as the signal aborts, or resolve when `promise` settles first.
     * @template T
     * @param {Promise<T>} promise
     * @returns {Promise<T>}
     */
    race<T>(promise: Promise<T>): Promise<T>;
}
export type DeadlineOptions = {
    /**
     * TCP connect (and proxy handshake) must complete within this
     */
    connectMs?: number | undefined;
    /**
     * TLS handshake must complete within this
     */
    handshakeMs?: number | undefined;
    /**
     * response status line + headers must arrive within this
     */
    headersMs?: number | undefined;
    /**
     * maximum gap between body chunks
     */
    idleMs?: number | undefined;
    /**
     * hard ceiling on the whole request; 0 disables it
     */
    totalMs?: number | undefined;
};
import { TimeoutError } from '../errors.js';
