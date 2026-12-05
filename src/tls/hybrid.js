// Key exchange primitives: classical ECDH/X25519 and X25519MLKEM768 hybrid
// (draft-kwiatkowski-tls-ecdhe-mlkem: ML-KEM first in client share, server share, and secret).

import { TlsError, TlsUnsupportedError, codes, hex16 } from '../errors.js';
import { concat } from '../util/bytes.js';
import { GROUP, GROUP_PARAMS } from './constants.js';
import { requireSupportedGroup } from './extensions.js';

export const HYBRID_GROUP = GROUP.x25519mlkem768;
const P = GROUP_PARAMS[HYBRID_GROUP];

/**
 * Injected ML-KEM-768 implementation (FIPS 203).
 * @typedef {object} MlKem768
 * @property {(seed?: Uint8Array) => { publicKey: Uint8Array, secretKey: Uint8Array }} keygen
 * @property {(publicKey: Uint8Array) => { cipherText: Uint8Array, sharedSecret: Uint8Array }} encapsulate
 * @property {(cipherText: Uint8Array, secretKey: Uint8Array) => Uint8Array} decapsulate
 */

/**
 * Ephemeral private material for X25519MLKEM768.
 * @typedef {object} HybridPrivate
 * @property {Uint8Array} mlkemSecretKey
 * @property {CryptoKey} classicalPrivateKey
 */

function checkLen(actual, want, what) {
  if (actual !== want) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `X25519MLKEM768 ${what} is ${actual} bytes, expected ${want}`,
      { group: HYBRID_GROUP, got: actual, expected: want },
    );
  }
}

/**
 * Generate a classical ECDH/X25519 key share via WebCrypto (or injected `deps.generateKeyPair`).
 * @private
 * @param {number} group
 * @param {import('./connect.js').TlsDeps} [deps]
 * @returns {Promise<{ group: number, keyExchange: Uint8Array, privateKey: CryptoKey }>}
 */
export async function generateClassicalKeyShare(group, deps = {}) {
  const params = requireSupportedGroup(group, 'ClientHello');
  const gen =
    deps.generateKeyPair ??
    ((algorithm) => crypto.subtle.generateKey(algorithm, false, ['deriveBits']));
  const pair = await gen(params.algorithm, group);
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  if (raw.byteLength !== params.publicLen) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `generated a ${raw.byteLength}-byte public key for group ${hex16(group)}, expected ${params.publicLen}`,
    );
  }
  return { group, keyExchange: raw, privateKey: pair.privateKey };
}

/**
 * Derive a classical ECDH/X25519 shared secret with length, point-format, and small-order checks.
 * @private
 * @param {number} group
 * @param {CryptoKey} privateKey
 * @param {Uint8Array} peerKey
 * @returns {Promise<Uint8Array>}
 */
export async function deriveClassicalSecret(group, privateKey, peerKey) {
  const params = requireSupportedGroup(group, 'ServerHello');
  if (peerKey.byteLength !== params.publicLen) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `server key_share for group ${hex16(group)} is ${peerKey.byteLength} bytes, expected ${params.publicLen}`,
      { group, got: peerKey.byteLength, expected: params.publicLen },
    );
  }
  if (params.kind === 'ec' && peerKey[0] !== 0x04) {
    throw new TlsUnsupportedError(
      codes.TLS_GROUP_UNSUPPORTED,
      `server sent a compressed or invalid EC point (first byte 0x${peerKey[0].toString(16)}) ` +
        `for group ${hex16(group)}; only uncompressed points are supported`,
      { group, firstByte: peerKey[0] },
    );
  }
  let peer;
  try {
    peer = await crypto.subtle.importKey('raw', peerKey, params.algorithm, false, []);
  } catch (cause) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `server key_share for group ${hex16(group)} is not a valid public key: ${cause?.message}`,
      { group },
    );
  }
  const bits = params.kind === 'x25519' ? params.secretLen * 8 : params.secretBits;
  let shared;
  try {
    shared = new Uint8Array(
      await crypto.subtle.deriveBits({ ...params.algorithm, public: peer }, privateKey, bits),
    );
  } catch (cause) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `key agreement failed for group ${hex16(group)}: ${cause?.message ?? cause}. ` +
        'This usually means the server sent a degenerate or small-order public key.',
      { group },
    );
  }
  if (params.kind === 'x25519' && shared.every((b) => b === 0)) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      'X25519 shared secret is all zeroes, indicating a small-order server key_share',
    );
  }
  return shared;
}

/**
 * Generate a client key share for X25519MLKEM768 (1216 bytes: ML-KEM ek || X25519 pub).
 * @param {MlKem768} kem
 * @param {import('./connect.js').TlsDeps} [deps]
 * @returns {Promise<{ group: number, keyExchange: Uint8Array, privateKey: HybridPrivate }>}
 */
export async function generateHybridKeyShare(kem, deps = {}) {
  requireKem(kem);
  const mlkem = deps.randomBytes ? kem.keygen(deps.randomBytes(64)) : kem.keygen();
  checkLen(mlkem.publicKey?.byteLength, P.mlkemPublicLen, 'ML-KEM encapsulation key');
  checkLen(mlkem.secretKey?.byteLength, P.mlkemSecretKeyLen, 'ML-KEM decapsulation key');

  const classical = await generateClassicalKeyShare(GROUP.x25519, deps);
  checkLen(classical.keyExchange.byteLength, P.classicalPublicLen, 'X25519 public key');

  return {
    group: HYBRID_GROUP,
    keyExchange: concat([mlkem.publicKey, classical.keyExchange]),
    privateKey: { mlkemSecretKey: mlkem.secretKey, classicalPrivateKey: classical.privateKey },
  };
}

/**
 * Derive the 64-byte hybrid shared secret (ML-KEM ss || X25519 ss) from the 1120-byte server share.
 * @param {MlKem768} kem
 * @param {HybridPrivate} privateKey
 * @param {Uint8Array} serverShare
 * @returns {Promise<Uint8Array>}
 */
export async function deriveHybridSecret(kem, privateKey, serverShare) {
  requireKem(kem);
  if (!privateKey || !privateKey.mlkemSecretKey || !privateKey.classicalPrivateKey) {
    throw new TlsError(
      codes.CONFIG_INVALID,
      'X25519MLKEM768 derivation needs the ML-KEM decapsulation key and the X25519 private key',
    );
  }
  checkLen(serverShare.byteLength, P.serverShareLen, 'server key_share');
  const ciphertext = serverShare.subarray(0, P.mlkemCiphertextLen);
  const classicalPublic = serverShare.subarray(P.mlkemCiphertextLen);

  const mlkemSecret = kem.decapsulate(ciphertext, privateKey.mlkemSecretKey);
  checkLen(mlkemSecret?.byteLength, P.classicalSecretLen, 'ML-KEM shared secret');

  const classicalSecret = await deriveClassicalSecret(
    GROUP.x25519,
    privateKey.classicalPrivateKey,
    classicalPublic,
  );
  return concat([mlkemSecret, classicalSecret]);
}

/** @param {MlKem768} kem */
function requireKem(kem) {
  if (typeof kem?.keygen !== 'function' || typeof kem?.decapsulate !== 'function') {
    throw new TlsError(
      codes.CONFIG_INVALID,
      `${hex16(HYBRID_GROUP)} (x25519mlkem768) was reached but no ML-KEM-768 implementation was ` +
        'supplied; pass one as `groups: { x25519mlkem768: impl }` with keygen()/encapsulate()/' +
        'decapsulate()',
      { group: HYBRID_GROUP },
    );
  }
}
