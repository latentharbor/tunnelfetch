/**
 * TLS 1.3 per-record nonce: static_iv XOR left-padded 64-bit sequence number (RFC 8446 s5.3).
 * @param {Uint8Array} iv
 * @param {number | bigint} seq
 * @returns {Uint8Array}
 */
export function buildNonce(iv: Uint8Array, seq: number | bigint): Uint8Array;
/**
 * Record protection for one direction under one key.
 * @typedef {object} Aead
 * @property {number} version
 * @property {(seq: number | bigint, type: number, plaintext: Uint8Array,
 *   opts?: { padding?: number, scratch?: Uint8Array }) => Promise<Uint8Array>} encrypt
 * @property {(seq: number | bigint, body: Uint8Array, header: Uint8Array)
 *   => Promise<{ type: number, plaintext: Uint8Array }>} decrypt
 */
/**
 * @typedef {object} AeadOptions
 * @property {number} [version] `TLS13` (default) or `TLS12`
 * @property {number} cipher cipher suite id, must have CIPHER_PARAMS
 * @property {Uint8Array} key
 * @property {Uint8Array} iv 12-byte static IV for TLS 1.3, 4-byte implicit salt for TLS 1.2
 * @property {{seal: (k: Uint8Array, n: Uint8Array, p: Uint8Array, aad: Uint8Array) => Uint8Array,
 *             open: (k: Uint8Array, n: Uint8Array, c: Uint8Array, aad: Uint8Array) => Uint8Array | null}}
 *   [impl] caller-supplied AEAD, required for ChaCha20-Poly1305
 */
/**
 * Create record protection for one direction under one key.
 * @param {AeadOptions} opts
 * @returns {Promise<Aead>}
 */
export function createAead({ version, cipher, key, iv, impl }: AeadOptions): Promise<Aead>;
/**
 * Record protection for one direction under one key.
 */
export type Aead = {
    version: number;
    encrypt: (seq: number | bigint, type: number, plaintext: Uint8Array, opts?: {
        padding?: number;
        scratch?: Uint8Array;
    }) => Promise<Uint8Array>;
    decrypt: (seq: number | bigint, body: Uint8Array, header: Uint8Array) => Promise<{
        type: number;
        plaintext: Uint8Array;
    }>;
};
export type AeadOptions = {
    /**
     * `TLS13` (default) or `TLS12`
     */
    version?: number | undefined;
    /**
     * cipher suite id, must have CIPHER_PARAMS
     */
    cipher: number;
    key: Uint8Array;
    /**
     * 12-byte static IV for TLS 1.3, 4-byte implicit salt for TLS 1.2
     */
    iv: Uint8Array;
    /**
     * caller-supplied AEAD, required for ChaCha20-Poly1305
     */
    impl?: {
        seal: (k: Uint8Array, n: Uint8Array, p: Uint8Array, aad: Uint8Array) => Uint8Array;
        open: (k: Uint8Array, n: Uint8Array, c: Uint8Array, aad: Uint8Array) => Uint8Array | null;
    } | undefined;
};
