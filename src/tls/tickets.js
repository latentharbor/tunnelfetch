// TLS 1.3 resumption ticket store: keyed by full connection/trust configuration, single-use, LRU-bounded.

import { TlsError, codes } from '../errors.js';
import { hashLength } from './keyschedule.js';

/** RFC 8446 s4.6.1: clients MUST NOT cache tickets longer than seven days. */
const MAX_LIFETIME_SEC = 604800;

export class TicketStore {
  /**
   * @param {object} [opts]
   * @param {number} [opts.maxPerKey] tickets retained per key (default 2)
   * @param {number} [opts.maxKeys] maximum distinct keys held with LRU eviction (default 256)
   * @param {() => number} [opts.now] epoch-ms clock source, injectable for tests
   */
  constructor({ maxPerKey = 2, maxKeys = 256, now = () => Date.now() } = {}) {
    /** @private @type {Map<string, Array<StoredTicket>>} */
    this._byKey = new Map();
    /** @private */
    this._maxPerKey = maxPerKey;
    /** @private */
    this._maxKeys = maxKeys;
    /** @private */
    this._now = now;
  }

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
  get size() {
    let n = 0;
    for (const list of this._byKey.values()) n += list.length;
    return n;
  }

  /**
   * Store a captured ticket under `key`. Returns whether it was retained.
   * @param {string} key pool key binding host, proxy, trust policy, and TLS options
   * @param {import('./connect.js').CapturedTicket} captured
   * @returns {boolean}
   */
  put(key, captured) {
    const { identity, psk, hash, lifetimeSec, ageAdd } = captured;
    hashLength(hash);
    if (
      !(identity instanceof Uint8Array) ||
      identity.byteLength === 0 ||
      !(psk instanceof Uint8Array) ||
      psk.byteLength === 0
    ) {
      throw new TlsError(
        codes.TLS_TICKET,
        'a captured ticket needs a non-empty identity and PSK; refusing to store a blank credential',
      );
    }
    if (!Number.isInteger(lifetimeSec) || !Number.isInteger(ageAdd)) {
      throw new TlsError(
        codes.TLS_TICKET,
        `ticket lifetime ${lifetimeSec} / age_add ${ageAdd} are not integers`,
        { lifetimeSec, ageAdd },
      );
    }
    if (lifetimeSec <= 0 || this._maxPerKey <= 0 || this._maxKeys <= 0) return false;
    const lifetimeMs = Math.min(lifetimeSec, MAX_LIFETIME_SEC) * 1000;
    const existing = this._byKey.get(key);
    const list = existing ?? [];
    if (existing) this._byKey.delete(key); // refresh LRU position
    list.push({
      identity: identity.slice(), // detach from coalesced record buffers
      psk: psk.slice(),
      hash,
      ageAdd,
      lifetimeMs,
      receivedAtMs: this._now(),
      peer: captured.peer ?? null,
      cipherSuite: captured.cipherSuite,
    });
    while (list.length > this._maxPerKey) list.shift();
    this._byKey.set(key, list);
    while (this._byKey.size > this._maxKeys) {
      const oldest = this._byKey.keys().next().value;
      if (oldest === undefined) break;
      this._byKey.delete(oldest);
    }
    return true;
  }

  /**
   * Take the freshest unexpired ticket for `key` (single-use), or null.
   * @param {string} key
   * @returns {import('./connect.js').ResumptionOffer | null}
   */
  take(key) {
    const list = this._byKey.get(key);
    if (!list) return null;
    while (list.length > 0) {
      const t = /** @type {StoredTicket} */ (list.pop());
      const age = this._now() - t.receivedAtMs;
      if (age >= t.lifetimeMs) continue;
      this._byKey.delete(key);
      if (list.length > 0) this._byKey.set(key, list); // refresh LRU position
      return {
        identity: t.identity,
        psk: t.psk,
        hash: t.hash,
        peer: t.peer,
        obfuscatedTicketAge: () => {
          const ms = Math.max(0, this._now() - t.receivedAtMs);
          return (ms + t.ageAdd) % 0x100000000;
        },
      };
    }
    this._byKey.delete(key);
    return null;
  }

  /** Drop all stored tickets. */
  clear() {
    this._byKey.clear();
  }
}
