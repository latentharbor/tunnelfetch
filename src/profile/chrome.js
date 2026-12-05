// Self-contained Chrome 150 profile with bundled ChaCha20-Poly1305, ML-KEM-768, brotli, and zstd.

import { chrome as declaration } from '../profiles.js';
import { chacha20poly1305 } from './vendor/chacha20poly1305.js';
import { mlkem768 } from './vendor/mlkem768.js';
import { br } from './vendor/brotli-dec.js';
import { zstd } from './vendor/zstd-dec.js';

/**
 * Chrome 150 profile with all required WASM crypto and content-encoding codecs pre-wired.
 * @type {import('../profiles.js').FingerprintProfile & {
 *   ciphers: Record<string, unknown>, groups: Record<string, unknown>,
 *   decoders: Record<string, unknown> }}
 */
export const chrome = Object.freeze({
  ...declaration,
  name: `${declaration.name} (with bundled crypto and codecs)`,
  ciphers: Object.freeze({ chacha20: chacha20poly1305 }),
  groups: Object.freeze({ x25519mlkem768: mlkem768 }),
  decoders: Object.freeze({ br, zstd }),
});

export { chacha20poly1305, mlkem768, br, zstd };
