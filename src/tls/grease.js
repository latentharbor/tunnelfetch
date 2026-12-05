// GREASE (RFC 8701) reserved values and Chromium-style extension shuffling.

/** The sixteen reserved GREASE values (RFC 8701 s2): 0x0A0A, 0x1A1A, ... 0xFAFA. */
export const GREASE_VALUES = Object.freeze(
  Array.from({ length: 16 }, (_, i) => (i << 12) | 0x0a00 | (i << 4) | 0x0a),
);

/**
 * @param {number} v
 * @returns {boolean}
 */
export function isGrease(v) {
  return (v & 0x0f0f) === 0x0a0a && v >>> 8 === (v & 0xff);
}

/**
 * Deterministic PRNG for GREASE values and extension shuffles.
 * @param {number} seed
 * @returns {{ take: () => number, next: () => number }}
 */
export function greaseSource(seed) {
  let s = seed >>> 0 || 0x9e3779b9;
  const next = () => {
    s ^= s << 13;
    s >>>= 0;
    s ^= s >> 17;
    s ^= s << 5;
    s >>>= 0;
    return s;
  };
  const used = new Set();
  return {
    take() {
      for (let i = 0; i < 64; i++) {
        const v = GREASE_VALUES[next() % GREASE_VALUES.length];
        if (!used.has(v)) {
          used.add(v);
          return v;
        }
      }
      /* c8 ignore next */
      return GREASE_VALUES[used.size % GREASE_VALUES.length];
    },
    next,
  };
}

/**
 * Fisher-Yates shuffle over the middle extensions, keeping leading/trailing GREASE and
 * trailing pre_shared_key pinned at the ends.
 * @param {Array<Uint8Array>} parts
 * @param {{ next: () => number }} rng
 * @param {(e: Uint8Array) => number} typeOf
 * @param {number} pskType
 * @returns {Array<Uint8Array>}
 */
export function shuffleExtensions(parts, rng, typeOf, pskType) {
  const out = [...parts];
  let lo = 0;
  while (lo < out.length && isGrease(typeOf(out[lo]))) lo++;
  let hi = out.length - 1;
  while (hi > lo && (isGrease(typeOf(out[hi])) || typeOf(out[hi]) === pskType)) hi--;
  for (let i = hi; i > lo; i--) {
    const j = lo + (rng.next() % (i - lo + 1));
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

/**
 * GREASE key_share entry: reserved group with a single zero byte (matching Chromium).
 * @param {number} group
 * @returns {{ group: number, keyExchange: Uint8Array }}
 */
export function greaseKeyShare(group) {
  return { group, keyExchange: Uint8Array.of(0x00) };
}
