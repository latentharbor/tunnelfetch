/**
 * Chrome 150 profile with all required WASM crypto and content-encoding codecs pre-wired.
 * @type {import('../profiles.js').FingerprintProfile & {
 *   ciphers: Record<string, unknown>, groups: Record<string, unknown>,
 *   decoders: Record<string, unknown> }}
 */
export const chrome: import("../profiles.js").FingerprintProfile & {
    ciphers: Record<string, unknown>;
    groups: Record<string, unknown>;
    decoders: Record<string, unknown>;
};
import { chacha20poly1305 } from './vendor/chacha20poly1305.js';
import { mlkem768 } from './vendor/mlkem768.js';
import { br } from './vendor/brotli-dec.js';
import { zstd } from './vendor/zstd-dec.js';
export { chacha20poly1305, mlkem768, br, zstd };
