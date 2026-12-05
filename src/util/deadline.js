// Event-driven request deadlines (no synchronous clock polling).

import { TimeoutError, codes } from '../errors.js';

/**
 * @typedef {object} DeadlineOptions
 * @property {number} [connectMs]    TCP connect (and proxy handshake) must complete within this
 * @property {number} [handshakeMs]  TLS handshake must complete within this
 * @property {number} [headersMs]    response status line + headers must arrive within this
 * @property {number} [idleMs]       maximum gap between body chunks
 * @property {number} [totalMs]      hard ceiling on the whole request; 0 disables it
 */

export const DEFAULT_DEADLINES = Object.freeze({
  connectMs: 10_000,
  handshakeMs: 15_000,
  headersMs: 30_000,
  idleMs: 60_000,
  totalMs: 0,
});

/**
 * Owns every timer for one request and exposes a single AbortSignal that fires when any elapses.
 */
export class DeadlineController {
  /**
   * @param {DeadlineOptions} [options]
   * @param {{ signal?: AbortSignal, setTimer?: typeof setTimeout, clearTimer?: typeof clearTimeout }} [env]
   */
  constructor(options = {}, env = {}) {
    this.options = { ...DEFAULT_DEADLINES, ...options };
    /** @private */
    this._customTimer = Boolean(env.setTimer || env.clearTimer);
    /** @private */
    this._setTimer = env.setTimer ?? ((fn, ms) => setTimeout(fn, ms));
    /** @private */
    this._clearTimer = env.clearTimer ?? ((id) => clearTimeout(id));
    /** @private */
    this._controller = new AbortController();
    /** @private @type {any} */
    this._phaseTimer = null;
    /** @private @type {string | null} */
    this._phaseName = null;
    /** @private @type {any} */
    this._idleTimer = null;
    /** @private */
    this._idleArmedAt = -1;
    /** @private @type {any} */
    this._totalTimer = null;
    /** @private */
    this._settled = false;
    /** @private @type {Promise<never> | null} */
    this.__abortP = null;
    /** @type {TimeoutError | null} */
    this.error = null;

    if (this.options.totalMs > 0) {
      this._totalTimer = this._setTimer(
        () => this._fire(codes.TIMEOUT_TOTAL, 'total', this.options.totalMs),
        this.options.totalMs,
      );
    }

    const outer = env.signal;
    if (outer) {
      if (outer.aborted) this._abortFromOuter(outer);
      else {
        /** @private */
        this._onOuterAbort = () => this._abortFromOuter(outer);
        outer.addEventListener('abort', this._onOuterAbort, { once: true });
        /** @private @type {AbortSignal | null} */
        this._outer = outer;
      }
    }
  }

  get signal() {
    return this._controller.signal;
  }

  get aborted() {
    return this._controller.signal.aborted;
  }

  /** @private @param {AbortSignal} outer */
  _abortFromOuter(outer) {
    if (this._settled) return;
    this._settled = true;
    this._clearAll();
    this._controller.abort(outer.reason ?? new Error('aborted by caller'));
  }

  /**
   * @private
   * @param {string} code
   * @param {string} phase
   * @param {number} ms
   */
  _fire(code, phase, ms) {
    if (this._settled) return;
    this._settled = true;
    this._clearAll();
    this.error = new TimeoutError(code, `${phase} deadline of ${ms}ms elapsed`, { phase, ms });
    this._controller.abort(this.error);
  }

  /** @private */
  _clearAll() {
    for (const t of [this._phaseTimer, this._idleTimer, this._totalTimer]) {
      if (t !== null && t !== undefined) this._clearTimer(t);
    }
    this._phaseTimer = this._idleTimer = this._totalTimer = null;
    this._idleArmedAt = -1;
  }

  /**
   * Start a bounded phase (`connect`, `handshake`, `headers`). Returns a function that ends it.
   * @param {'connect' | 'handshake' | 'headers'} name
   * @returns {() => void}
   */
  beginPhase(name) {
    if (this._settled) return () => {};
    this.endPhase();
    const ms = this.options[`${name}Ms`];
    if (!ms || ms <= 0) return () => {};
    this._phaseName = name;
    const code =
      name === 'connect' ? codes.TIMEOUT_CONNECT
      : name === 'handshake' ? codes.TIMEOUT_HANDSHAKE
      : codes.TIMEOUT_HEADERS;
    this._phaseTimer = this._setTimer(() => this._fire(code, name, ms), ms);
    return () => this.endPhase();
  }

  endPhase() {
    if (this._phaseTimer !== null) {
      this._clearTimer(this._phaseTimer);
      this._phaseTimer = null;
      this._phaseName = null;
    }
  }

  /** Arm the idle deadline. Call `touch()` as body chunks arrive. */
  beginIdle() {
    this.endPhase();
    this.touch();
  }

  touch() {
    const ms = this.options.idleMs;
    if (!ms || ms <= 0 || this._settled) return;
    // Coalesce burst touches that land within the same tick / coarse window on real timers.
    // On runtimes where Date.now() freezes inside a slice, now === _idleArmedAt skips redundant
    // clearTimeout+setTimeout calls across thousands of buffered SSE chunks with zero drift.
    if (!this._customTimer && this._idleTimer !== null) {
      const now = Date.now();
      const coalesce = ms >= 1000 ? 250 : 0;
      if (now - this._idleArmedAt <= coalesce) return;
      this._idleArmedAt = now;
    } else if (!this._customTimer) {
      this._idleArmedAt = Date.now();
    }
    if (this._idleTimer !== null) this._clearTimer(this._idleTimer);
    this._idleTimer = this._setTimer(() => this._fire(codes.TIMEOUT_IDLE, 'idle', ms), ms);
  }

  /** Release every timer and outer abort listener. Idempotent. */
  dispose() {
    this._settled = true;
    this._clearAll();
    if (this._outer && this._onOuterAbort) {
      this._outer.removeEventListener('abort', this._onOuterAbort);
      this._outer = null;
    }
  }

  /** @private @returns {Promise<never>} */
  get _abortPromise() {
    if (!this.__abortP) {
      this.__abortP = new Promise((_, reject) => {
        if (this.aborted) reject(this.signal.reason);
        else this.signal.addEventListener('abort', () => reject(this.signal.reason), { once: true });
      });
      this.__abortP.catch(() => {});
    }
    return this.__abortP;
  }

  /**
   * Reject as soon as the signal aborts, or resolve when `promise` settles first.
   * @template T
   * @param {Promise<T>} promise
   * @returns {Promise<T>}
   */
  race(promise) {
    if (this.aborted) {
      promise.catch(() => {});
      return Promise.reject(this.signal.reason);
    }
    return Promise.race([promise, this._abortPromise]);
  }
}

/**
 * Wrap a body stream so every chunk touches the idle deadline and aborts surface as TimeoutError.
 * @param {ReadableStream<Uint8Array>} source
 * @param {DeadlineController} deadlines
 * @returns {ReadableStream<Uint8Array>}
 */
export function withIdleDeadline(source, deadlines) {
  const reader = source.getReader();
  return new ReadableStream(
    {
      async pull(controller) {
        try {
          const { value, done } = await deadlines.race(reader.read());
          if (done) {
            deadlines.dispose();
            controller.close();
            return;
          }
          deadlines.touch();
          controller.enqueue(value);
        } catch (e) {
          deadlines.dispose();
          try {
            await reader.cancel(e);
          } catch {
            /* source already errored */
          }
          controller.error(e);
        }
      },
      async cancel(reason) {
        deadlines.dispose();
        try {
          await reader.cancel(reason);
        } catch {
          /* already gone */
        }
      },
    },
    { highWaterMark: 0 },
  );
}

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
export function withDeadline(promise, ms, code, what, env = {}) {
  if (!ms || ms <= 0) return promise;
  const setTimer = env.setTimer ?? ((fn, delay) => setTimeout(fn, delay));
  const clearTimer = env.clearTimer ?? ((id) => clearTimeout(id));
  return new Promise((resolve, reject) => {
    const t = setTimer(
      () => reject(new TimeoutError(code, `${what} did not complete within ${ms}ms`, { ms, what })),
      ms,
    );
    promise.then(
      (v) => {
        clearTimer(t);
        resolve(v);
      },
      (e) => {
        clearTimer(t);
        reject(e);
      },
    );
  });
}
