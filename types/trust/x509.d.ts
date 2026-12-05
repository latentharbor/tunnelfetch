/**
 * A parsed X.500 Name. `bytes` is the exact DER used for all issuer/subject comparisons.
 * @typedef {object} DistinguishedName
 * @property {Uint8Array} bytes
 * @property {Array<Array<{ oid: string, value: string }>>} rdns
 * @property {string} text human-readable 'CN=..., O=...' form
 */
/**
 * Parse an X.500 Name (`SEQUENCE OF SET OF { type, value }`).
 * @param {Uint8Array} bytes
 * @param {import('./der.js').Tlv} tlv
 * @returns {DistinguishedName}
 */
export function parseName(bytes: Uint8Array, tlv: import("./der.js").Tlv): DistinguishedName;
/**
 * One GeneralSubtree entry. Unenforceable forms are preserved as `{ type: 'other' }` so
 * critical nameConstraints reject fail-closed in path.js.
 * @typedef {{ type: 'dns', value: string } | { type: 'email', value: string }
 *   | { type: 'uri', value: string } | { type: 'ip', addr: Uint8Array, mask: Uint8Array }
 *   | { type: 'other', tag: number }} NameConstraintSubtree
 */
/**
 * @typedef {object} NameConstraints
 * @property {ReadonlyArray<NameConstraintSubtree> | null} permitted
 * @property {ReadonlyArray<NameConstraintSubtree> | null} excluded
 */
/**
 * Parse NameConstraints (RFC 5280 s4.2.1.10) from its `extnValue` bytes.
 * @param {Uint8Array} valueBytes
 * @returns {NameConstraints}
 */
export function parseNameConstraints(valueBytes: Uint8Array): NameConstraints;
/**
 * Parse `AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }`.
 * @param {Uint8Array} bytes
 * @param {import('./der.js').Tlv} tlv
 * @param {string} what
 * @returns {AlgorithmId}
 */
export function parseAlgorithmIdentifier(bytes: Uint8Array, tlv: import("./der.js").Tlv, what: string): AlgorithmId;
/**
 * Verification plan for one signature. For ECDSA, path.js completes the curve from the issuer SPKI.
 * @typedef {object} SignaturePlan
 * @property {'rsa-pkcs1' | 'rsa-pss' | 'ecdsa' | 'ed25519'} kind
 * @property {number} [scheme]
 * @property {'SHA-256' | 'SHA-384' | 'SHA-512'} [hash]
 * @property {string} name
 */
/**
 * Map a certificate or OCSP response signatureAlgorithm to a verification plan, rejecting weak
 * (MD-family / SHA-1) and unsupported algorithms by OID before any cryptography runs.
 * @param {{ signatureAlgorithm: AlgorithmId, subject: { text: string } }} cert
 * @returns {SignaturePlan}
 */
export function resolveSignatureScheme(cert: {
    signatureAlgorithm: AlgorithmId;
    subject: {
        text: string;
    };
}): SignaturePlan;
/**
 * Parse a bare SubjectPublicKeyInfo DER element (e.g. from a stored trust anchor).
 * @param {Uint8Array} spkiDer
 * @returns {Spki}
 */
export function parseSubjectPublicKeyInfo(spkiDer: Uint8Array): Spki;
/**
 * Parse one DER certificate into a frozen structure. Throws CERT_PARSE on malformed DER and
 * CERT_CONSTRAINT on out-of-range RSA key sizes.
 * @param {Uint8Array} der
 * @returns {Certificate}
 */
export function parseCertificate(der: Uint8Array): Certificate;
/**
 * Extract every CERTIFICATE block from PEM text as DER.
 * @param {string} text
 * @returns {Uint8Array[]}
 */
export function decodePem(text: string): Uint8Array[];
export namespace OID {
    let rsaEncryption: "1.2.840.113549.1.1.1";
    let rsassaPss: "1.2.840.113549.1.1.10";
    let ecPublicKey: "1.2.840.10045.2.1";
    let ed25519: "1.3.101.112";
    let secp256r1: "1.2.840.10045.3.1.7";
    let secp384r1: "1.3.132.0.34";
    let secp521r1: "1.3.132.0.35";
    let sha256WithRsa: "1.2.840.113549.1.1.11";
    let sha384WithRsa: "1.2.840.113549.1.1.12";
    let sha512WithRsa: "1.2.840.113549.1.1.13";
    let ecdsaWithSha256: "1.2.840.10045.4.3.2";
    let ecdsaWithSha384: "1.2.840.10045.4.3.3";
    let ecdsaWithSha512: "1.2.840.10045.4.3.4";
    let sha1: "1.3.14.3.2.26";
    let sha256: "2.16.840.1.101.3.4.2.1";
    let sha384: "2.16.840.1.101.3.4.2.2";
    let sha512: "2.16.840.1.101.3.4.2.3";
    let mgf1: "1.2.840.113549.1.1.8";
    let subjectKeyIdentifier: "2.5.29.14";
    let keyUsage: "2.5.29.15";
    let subjectAltName: "2.5.29.17";
    let issuerAltName: "2.5.29.18";
    let basicConstraints: "2.5.29.19";
    let nameConstraints: "2.5.29.30";
    let crlDistributionPoints: "2.5.29.31";
    let certificatePolicies: "2.5.29.32";
    let authorityKeyIdentifier: "2.5.29.35";
    let extendedKeyUsage: "2.5.29.37";
    let freshestCrl: "2.5.29.46";
    let authorityInfoAccess: "1.3.6.1.5.5.7.1.1";
    let subjectInfoAccess: "1.3.6.1.5.5.7.1.11";
    let tlsFeature: "1.3.6.1.5.5.7.1.24";
    let sctList: "1.3.6.1.4.1.11129.2.4.2";
    let serverAuth: "1.3.6.1.5.5.7.3.1";
    let clientAuth: "1.3.6.1.5.5.7.3.2";
    let ocspSigning: "1.3.6.1.5.5.7.3.9";
    let anyExtendedKeyUsage: "2.5.29.37.0";
    let ocspBasic: "1.3.6.1.5.5.7.48.1.1";
    let ocspNonce: "1.3.6.1.5.5.7.48.1.2";
    let ocspNocheck: "1.3.6.1.5.5.7.48.1.5";
}
/**
 * Extensions handled or judged safe when marked critical. Anything else marked critical is
 * recorded in `unknownCriticalExtensions` and rejected during path validation (RFC 5280 s6.1).
 */
export const KNOWN_EXTENSIONS: Set<"2.5.29.14" | "2.5.29.15" | "2.5.29.17" | "2.5.29.18" | "2.5.29.19" | "2.5.29.30" | "2.5.29.31" | "2.5.29.32" | "2.5.29.35" | "2.5.29.37" | "2.5.29.46" | "1.3.6.1.5.5.7.1.1" | "1.3.6.1.5.5.7.1.11" | "1.3.6.1.5.5.7.1.24" | "1.3.6.1.4.1.11129.2.4.2">;
/**
 * A parsed X.500 Name. `bytes` is the exact DER used for all issuer/subject comparisons.
 */
export type DistinguishedName = {
    bytes: Uint8Array;
    rdns: Array<Array<{
        oid: string;
        value: string;
    }>>;
    /**
     * human-readable 'CN=..., O=...' form
     */
    text: string;
};
/**
 * The nine RFC 5280 s4.2.1.3 KeyUsage bits, all explicit booleans.
 */
export type KeyUsage = {
    digitalSignature: boolean;
    nonRepudiation: boolean;
    keyEncipherment: boolean;
    dataEncipherment: boolean;
    keyAgreement: boolean;
    keyCertSign: boolean;
    cRLSign: boolean;
    encipherOnly: boolean;
    decipherOnly: boolean;
};
/**
 * SAN entries consulted by identity matching.
 */
export type SubjectAltNames = {
    present: boolean;
    dns: ReadonlyArray<string>;
    /**
     * raw 4- or 16-byte addresses
     */
    ip: ReadonlyArray<Uint8Array>;
    uri: ReadonlyArray<string>;
    email: ReadonlyArray<string>;
};
/**
 * One GeneralSubtree entry. Unenforceable forms are preserved as `{ type: 'other' }` so
 * critical nameConstraints reject fail-closed in path.js.
 */
export type NameConstraintSubtree = {
    type: "dns";
    value: string;
} | {
    type: "email";
    value: string;
} | {
    type: "uri";
    value: string;
} | {
    type: "ip";
    addr: Uint8Array;
    mask: Uint8Array;
} | {
    type: "other";
    tag: number;
};
export type NameConstraints = {
    permitted: ReadonlyArray<NameConstraintSubtree> | null;
    excluded: ReadonlyArray<NameConstraintSubtree> | null;
};
/**
 * Verification plan for one signature. For ECDSA, path.js completes the curve from the issuer SPKI.
 */
export type SignaturePlan = {
    kind: "rsa-pkcs1" | "rsa-pss" | "ecdsa" | "ed25519";
    scheme?: number | undefined;
    hash?: "SHA-256" | "SHA-384" | "SHA-512" | undefined;
    name: string;
};
/**
 * Parsed SubjectPublicKeyInfo. `spkiDer` is the exact original element slice.
 */
export type Spki = {
    algorithmOid: string;
    /**
     * named curve, EC keys only
     */
    curveOid: string | null;
    /**
     * the subjectPublicKey payload
     */
    keyBytes: Uint8Array;
    spkiDer: Uint8Array;
};
export type AlgorithmId = {
    oid: string;
    paramsBytes: Uint8Array | null;
    paramsTlv: import("./der.js").Tlv | null;
    /**
     * the whole AlgorithmIdentifier element
     */
    bytes: Uint8Array;
};
/**
 * A fully parsed certificate. Frozen; every byte field is a subarray of the original `der`.
 */
export type Certificate = {
    /**
     * the original bytes, never re-encoded
     */
    der: Uint8Array;
    /**
     * exact TBSCertificate slice the signature covers
     */
    tbsBytes: Uint8Array;
    /**
     * 1, 2 or 3
     */
    version: number;
    /**
     * hex of the INTEGER content bytes
     */
    serialNumber: string;
    /**
     * minimal DER INTEGER content bytes
     */
    serialBytes: Uint8Array;
    serialNegative: boolean;
    signatureAlgorithm: AlgorithmId;
    signature: Uint8Array;
    issuer: DistinguishedName;
    subject: DistinguishedName;
    /**
     * epoch ms
     */
    notBefore: number;
    /**
     * epoch ms
     */
    notAfter: number;
    spki: Spki;
    /**
     * by OID
     */
    extensions: Map<string, {
        critical: boolean;
        valueBytes: Uint8Array;
    }>;
    basicConstraints: {
        present: boolean;
        ca: boolean;
        pathLenConstraint: number | null;
    };
    keyUsage: KeyUsage | null;
    extendedKeyUsage: ReadonlyArray<string> | null;
    /**
     * RFC 7633 TLS Feature numbers
     */
    tlsFeatures: ReadonlyArray<number> | null;
    subjectAltNames: SubjectAltNames;
    subjectKeyIdentifier: Uint8Array | null;
    authorityKeyIdentifier: Uint8Array | null;
    nameConstraints: NameConstraints | null;
    unknownCriticalExtensions: ReadonlyArray<string>;
    /**
     * subject DER equals issuer DER
     */
    isSelfIssued: boolean;
};
