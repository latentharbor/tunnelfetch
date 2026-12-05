export const buildId: "ec15f83a678a";
export namespace chacha20poly1305 {
    /**
     * seal(key32, nonce12, plaintext, aad?) -> ciphertext||tag (RFC 8439 AEAD)
     * @param {Uint8Array} key
     * @param {Uint8Array} nonce
     * @param {Uint8Array} plaintext
     * @param {Uint8Array} [aad]
     * @returns {Uint8Array}
     */
    function seal(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad?: Uint8Array): Uint8Array;
    /**
     * open(key32, nonce12, ciphertextAndTag, aad?) -> plaintext; throws on auth failure
     * @param {Uint8Array} key
     * @param {Uint8Array} nonce
     * @param {Uint8Array} ciphertext
     * @param {Uint8Array} [aad]
     * @returns {Uint8Array}
     */
    function open(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad?: Uint8Array): Uint8Array;
}
