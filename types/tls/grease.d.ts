/**
 * @param {number} v
 * @returns {boolean}
 */
export function isGrease(v: number): boolean;
/**
 * Deterministic PRNG for GREASE values and extension shuffles.
 * @param {number} seed
 * @returns {{ take: () => number, next: () => number }}
 */
export function greaseSource(seed: number): {
    take: () => number;
    next: () => number;
};
/**
 * Fisher-Yates shuffle over the middle extensions, keeping leading/trailing GREASE and
 * trailing pre_shared_key pinned at the ends.
 * @param {Array<Uint8Array>} parts
 * @param {{ next: () => number }} rng
 * @param {(e: Uint8Array) => number} typeOf
 * @param {number} pskType
 * @returns {Array<Uint8Array>}
 */
export function shuffleExtensions(parts: Array<Uint8Array>, rng: {
    next: () => number;
}, typeOf: (e: Uint8Array) => number, pskType: number): Array<Uint8Array>;
/**
 * GREASE key_share entry: reserved group with a single zero byte (matching Chromium).
 * @param {number} group
 * @returns {{ group: number, keyExchange: Uint8Array }}
 */
export function greaseKeyShare(group: number): {
    group: number;
    keyExchange: Uint8Array;
};
/** The sixteen reserved GREASE values (RFC 8701 s2): 0x0A0A, 0x1A1A, ... 0xFAFA. */
export const GREASE_VALUES: readonly number[];
