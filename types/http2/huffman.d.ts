/**
 * Exact byte length of `bytes` when Huffman-encoded.
 * @param {Uint8Array} bytes
 * @returns {number}
 */
export function huffmanEncodedLength(bytes: Uint8Array): number;
/**
 * Write Huffman-encoded `bytes` directly into `out` at `offset`, returning the new offset.
 * Uses pure 32-bit integer bit ops (no floating-point pow/floor).
 * @param {Uint8Array} bytes
 * @param {Uint8Array} out
 * @param {number} offset
 * @returns {number}
 */
export function huffmanEncodeInto(bytes: Uint8Array, out: Uint8Array, offset: number): number;
/**
 * Single-pass Huffman encoder using integer bit ops, padding the final byte with EOS (all ones).
 * @param {Uint8Array} bytes
 * @returns {Uint8Array}
 */
export function huffmanEncode(bytes: Uint8Array): Uint8Array;
/**
 * Huffman-decode octets via 4-bit nibble DFA, failing closed on EOS and invalid padding.
 * @param {Uint8Array} bytes
 * @returns {Uint8Array}
 */
export function huffmanDecode(bytes: Uint8Array): Uint8Array;
