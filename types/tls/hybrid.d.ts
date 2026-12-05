/**
 * Generate a classical ECDH/X25519 key share via WebCrypto (or injected `deps.generateKeyPair`).
 * @private
 * @param {number} group
 * @param {import('./connect.js').TlsDeps} [deps]
 * @returns {Promise<{ group: number, keyExchange: Uint8Array, privateKey: CryptoKey }>}
 */
export function generateClassicalKeyShare(group: number, deps?: import("./connect.js").TlsDeps): Promise<{
    group: number;
    keyExchange: Uint8Array;
    privateKey: CryptoKey;
}>;
/**
 * Derive a classical ECDH/X25519 shared secret with length, point-format, and small-order checks.
 * @private
 * @param {number} group
 * @param {CryptoKey} privateKey
 * @param {Uint8Array} peerKey
 * @returns {Promise<Uint8Array>}
 */
export function deriveClassicalSecret(group: number, privateKey: CryptoKey, peerKey: Uint8Array): Promise<Uint8Array>;
/**
 * Generate a client key share for X25519MLKEM768 (1216 bytes: ML-KEM ek || X25519 pub).
 * @param {MlKem768} kem
 * @param {import('./connect.js').TlsDeps} [deps]
 * @returns {Promise<{ group: number, keyExchange: Uint8Array, privateKey: HybridPrivate }>}
 */
export function generateHybridKeyShare(kem: MlKem768, deps?: import("./connect.js").TlsDeps): Promise<{
    group: number;
    keyExchange: Uint8Array;
    privateKey: HybridPrivate;
}>;
/**
 * Derive the 64-byte hybrid shared secret (ML-KEM ss || X25519 ss) from the 1120-byte server share.
 * @param {MlKem768} kem
 * @param {HybridPrivate} privateKey
 * @param {Uint8Array} serverShare
 * @returns {Promise<Uint8Array>}
 */
export function deriveHybridSecret(kem: MlKem768, privateKey: HybridPrivate, serverShare: Uint8Array): Promise<Uint8Array>;
export const HYBRID_GROUP: number;
/**
 * Injected ML-KEM-768 implementation (FIPS 203).
 */
export type MlKem768 = {
    keygen: (seed?: Uint8Array) => {
        publicKey: Uint8Array;
        secretKey: Uint8Array;
    };
    encapsulate: (publicKey: Uint8Array) => {
        cipherText: Uint8Array;
        sharedSecret: Uint8Array;
    };
    decapsulate: (cipherText: Uint8Array, secretKey: Uint8Array) => Uint8Array;
};
/**
 * Ephemeral private material for X25519MLKEM768.
 */
export type HybridPrivate = {
    mlkemSecretKey: Uint8Array;
    classicalPrivateKey: CryptoKey;
};
