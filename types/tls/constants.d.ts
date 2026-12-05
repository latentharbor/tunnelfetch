export namespace RECORD_TYPE {
    let change_cipher_spec: number;
    let alert: number;
    let handshake: number;
    let application_data: number;
}
export namespace HANDSHAKE_TYPE {
    let client_hello: number;
    let server_hello: number;
    let new_session_ticket: number;
    let end_of_early_data: number;
    let encrypted_extensions: number;
    let certificate: number;
    let server_key_exchange: number;
    let certificate_request: number;
    let server_hello_done: number;
    let certificate_verify: number;
    let client_key_exchange: number;
    let finished: number;
    let certificate_status: number;
    let key_update: number;
    let message_hash: number;
}
export const HANDSHAKE_TYPE_NAME: {
    [k: string]: string;
};
/** Legacy record-layer version. Always 0x0303 on the wire after ClientHello (RFC 8446 s5.1). */
export const LEGACY_VERSION: 771;
export const TLS12: 771;
export const TLS13: 772;
export const VERSION_NAME: {
    768: string;
    769: string;
    770: string;
    771: string;
    772: string;
};
export namespace EXTENSION {
    let server_name: number;
    let status_request: number;
    let supported_groups: number;
    let ec_point_formats: number;
    let signature_algorithms: number;
    let alpn: number;
    let signed_certificate_timestamp: number;
    let extended_master_secret: number;
    let session_ticket: number;
    let pre_shared_key: number;
    let early_data: number;
    let supported_versions: number;
    let cookie: number;
    let psk_key_exchange_modes: number;
    let certificate_authorities: number;
    let signature_algorithms_cert: number;
    let key_share: number;
    let renegotiation_info: number;
}
export namespace CIPHER {
    let TLS_AES_128_GCM_SHA256: number;
    let TLS_AES_256_GCM_SHA384: number;
    let TLS_CHACHA20_POLY1305_SHA256: number;
    let TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: number;
    let TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: number;
    let TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: number;
    let TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: number;
}
/** Reverse map for error messages. */
export const CIPHER_NAME: {
    [k: string]: string;
};
/** Default TLS 1.3 suites in curl's captured preference order (AES-256 before AES-128). */
export const TLS13_CIPHERS: number[];
/** TLS 1.3 suites in curl 8.21.0's captured order when a ChaCha20 implementation is injected. */
export const TLS13_CIPHERS_WITH_CHACHA: number[];
/** Default TLS 1.2 suites in curl's relative order (AES-256 before AES-128, ECDSA before RSA). */
export const TLS12_CIPHERS: number[];
/**
 * Per-suite parameters. `hash` drives the key schedule; `keyLen` the AEAD key size.
 * @typedef {object} CipherParams
 * @property {'SHA-256' | 'SHA-384'} hash the only hashes any negotiable suite selects
 * @property {number} hashLen
 * @property {number} keyLen
 * @property {number} ivLen
 * @property {number} tagLen
 * @property {number} [fixedIvLen] TLS 1.2 only: the 4-byte implicit GCM salt of RFC 5288
 * @property {'ecdsa' | 'rsa'} [sig] TLS 1.2 only: the authentication family the suite names
 */
/** @type {{ [suite: number]: CipherParams }} */
export const CIPHER_PARAMS: {
    [suite: number]: CipherParams;
};
export namespace GROUP {
    let secp256r1: number;
    let secp384r1: number;
    let secp521r1: number;
    let x25519: number;
    let x448: number;
    let ffdhe2048: number;
    let x25519mlkem768: number;
}
export const GROUP_NAME: {
    [k: string]: string;
};
/** Default supported_groups in preference order (X25519 first, then NIST curves). */
export const SUPPORTED_GROUPS: number[];
/**
 * Group parameters discriminated on `kind` (`x25519`, `ec`, or `hybrid`).
 * @typedef {{ kind: 'x25519', algorithm: { name: string }, publicLen: number, secretLen: number }
 *   | { kind: 'ec', algorithm: { name: string, namedCurve: string }, publicLen: number,
 *       secretBits: number }
 *   | { kind: 'hybrid', clientShareLen: number, serverShareLen: number, secretLen: number,
 *       mlkemPublicLen: number, mlkemSecretKeyLen: number, mlkemCiphertextLen: number,
 *       classicalPublicLen: number, classicalSecretLen: number }} GroupParams
 */
/** @type {{ [group: number]: GroupParams }} */
export const GROUP_PARAMS: {
    [group: number]: GroupParams;
};
export namespace SIG_SCHEME {
    let rsa_pkcs1_sha256: number;
    let rsa_pkcs1_sha384: number;
    let rsa_pkcs1_sha512: number;
    let ecdsa_secp256r1_sha256: number;
    let ecdsa_secp384r1_sha384: number;
    let ecdsa_secp521r1_sha512: number;
    let rsa_pss_rsae_sha256: number;
    let rsa_pss_rsae_sha384: number;
    let rsa_pss_rsae_sha512: number;
    let ed25519: number;
    let ed448: number;
    let rsa_pss_pss_sha256: number;
    let rsa_pss_pss_sha384: number;
    let rsa_pss_pss_sha512: number;
    let rsa_pkcs1_sha1: number;
    let ecdsa_sha1: number;
}
export const SIG_SCHEME_NAME: {
    [k: string]: string;
};
/** Default signature_algorithms (SHA-1 schemes excluded). */
export const SUPPORTED_SIG_SCHEMES: number[];
/**
 * WebCrypto verification parameters per signature scheme.
 * @typedef {object} SigSchemeParams
 * @property {{ name: string, namedCurve?: string, hash?: string }} import importKey algorithm
 * @property {{ name: string, hash?: string, saltLength?: number }} verify verify() algorithm
 * @property {'ecdsa-der'} [format]
 * @property {number} [curveOrderLen] byte width of the curve order, ECDSA only
 */
/** @type {{ [scheme: number]: SigSchemeParams }} */
export const SIG_SCHEME_PARAMS: {
    [scheme: number]: SigSchemeParams;
};
export namespace ALERT_LEVEL {
    let warning: number;
    let fatal: number;
}
export const ALERT_DESC: {
    0: string;
    10: string;
    20: string;
    21: string;
    22: string;
    40: string;
    41: string;
    42: string;
    43: string;
    44: string;
    45: string;
    46: string;
    47: string;
    48: string;
    49: string;
    50: string;
    51: string;
    70: string;
    71: string;
    80: string;
    86: string;
    90: string;
    109: string;
    110: string;
    112: string;
    113: string;
    115: string;
    116: string;
    120: string;
};
/** RFC 8446 s5.1: plaintext fragments are at most 2^14 bytes; ciphertext adds at most 256. */
export const MAX_PLAINTEXT: number;
export const MAX_CIPHERTEXT: number;
export const ALPN_HTTP11: "http/1.1";
/** RFC 8446 s4.1.3 downgrade sentinels planted in the last 8 bytes of ServerHello.random. */
export const DOWNGRADE_SENTINEL_12: Uint8Array<ArrayBuffer>;
export const DOWNGRADE_SENTINEL_11: Uint8Array<ArrayBuffer>;
/** RFC 8446 s4.1.3: HelloRetryRequest is a ServerHello whose random is this fixed value. */
export const HELLO_RETRY_REQUEST_RANDOM: Uint8Array<ArrayBuffer>;
/**
 * Per-suite parameters. `hash` drives the key schedule; `keyLen` the AEAD key size.
 */
export type CipherParams = {
    /**
     * the only hashes any negotiable suite selects
     */
    hash: "SHA-256" | "SHA-384";
    hashLen: number;
    keyLen: number;
    ivLen: number;
    tagLen: number;
    /**
     * TLS 1.2 only: the 4-byte implicit GCM salt of RFC 5288
     */
    fixedIvLen?: number | undefined;
    /**
     * TLS 1.2 only: the authentication family the suite names
     */
    sig?: "ecdsa" | "rsa" | undefined;
};
/**
 * Group parameters discriminated on `kind` (`x25519`, `ec`, or `hybrid`).
 */
export type GroupParams = {
    kind: "x25519";
    algorithm: {
        name: string;
    };
    publicLen: number;
    secretLen: number;
} | {
    kind: "ec";
    algorithm: {
        name: string;
        namedCurve: string;
    };
    publicLen: number;
    secretBits: number;
} | {
    kind: "hybrid";
    clientShareLen: number;
    serverShareLen: number;
    secretLen: number;
    mlkemPublicLen: number;
    mlkemSecretKeyLen: number;
    mlkemCiphertextLen: number;
    classicalPublicLen: number;
    classicalSecretLen: number;
};
/**
 * WebCrypto verification parameters per signature scheme.
 */
export type SigSchemeParams = {
    /**
     * importKey algorithm
     */
    import: {
        name: string;
        namedCurve?: string;
        hash?: string;
    };
    /**
     * verify() algorithm
     */
    verify: {
        name: string;
        hash?: string;
        saltLength?: number;
    };
    format?: "ecdsa-der" | undefined;
    /**
     * byte width of the curve order, ECDSA only
     */
    curveOrderLen?: number | undefined;
};
