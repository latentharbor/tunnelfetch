export const buildId: "e17c38843d1e";
export namespace mlkem768 {
    export { PK_B as publicKeyBytes };
    export { SK_B as secretKeyBytes };
    export { CT_B as cipherTextBytes };
    export let sharedSecretBytes: number;
    /**
     * keygen(seed?) — seed is d||z (64 bytes) for ML-KEM.KeyGen_internal; omitted = fresh CSPRNG
     * @param {Uint8Array} [seed]
     * @returns {{ publicKey: Uint8Array, secretKey: Uint8Array }}
     */
    export function keygen(seed?: Uint8Array): {
        publicKey: Uint8Array;
        secretKey: Uint8Array;
    };
    /**
     * encapsulate(publicKey, msg?) — msg is m (32 bytes) for ML-KEM.Encaps_internal
     * @param {Uint8Array} publicKey
     * @param {Uint8Array} [msg]
     * @returns {{ cipherText: Uint8Array, sharedSecret: Uint8Array }}
     */
    export function encapsulate(publicKey: Uint8Array, msg?: Uint8Array): {
        cipherText: Uint8Array;
        sharedSecret: Uint8Array;
    };
    /**
     * decapsulate(cipherText, secretKey) -> sharedSecret (implicit rejection per FIPS 203)
     * @param {Uint8Array} cipherText
     * @param {Uint8Array} secretKey
     * @returns {Uint8Array}
     */
    export function decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array;
}
/** @type {number} */
declare const PK_B: number;
/** @type {number} */
declare const SK_B: number;
/** @type {number} */
declare const CT_B: number;
export {};
