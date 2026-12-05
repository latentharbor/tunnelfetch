/**
 * Parse a DER OCSPResponse (RFC 6960 s4.2.1). Throws OCSP_PARSE on malformed DER.
 * @param {Uint8Array} der
 * @returns {OcspResponse}
 */
export function parseOcspResponse(der: Uint8Array): OcspResponse;
/**
 * Verify a stapled OCSP response against the validated leaf and its issuer.
 * @param {object} args
 * @param {Uint8Array} args.staple DER OCSPResponse
 * @param {import('./x509.js').Certificate} args.leaf validated leaf certificate
 * @param {OcspIssuer} args.issuer validated issuer of `leaf`
 * @param {number} args.now epoch ms
 * @returns {Promise<OcspVerdict>}
 */
export function verifyOcspStaple({ staple, leaf, issuer, now }: {
    staple: Uint8Array;
    leaf: import("./x509.js").Certificate;
    issuer: OcspIssuer;
    now: number;
}): Promise<OcspVerdict>;
/**
 * CertID (RFC 6960 s4.1.1).
 */
export type OcspCertId = {
    hashOid: string;
    issuerNameHash: Uint8Array;
    issuerKeyHash: Uint8Array;
    /**
     * minimal DER INTEGER content bytes
     */
    serialBytes: Uint8Array;
};
/**
 * One parsed SingleResponse. Times are epoch ms.
 */
export type OcspSingleResponse = {
    certId: OcspCertId;
    status: {
        kind: "good";
    } | {
        kind: "unknown";
    } | {
        kind: "revoked";
        revocationTime: number;
        reason: number | null;
    };
    thisUpdate: number;
    nextUpdate: number | null;
};
/**
 * Parsed BasicOCSPResponse. `tbsBytes` is the exact original ResponseData slice.
 */
export type OcspBasicResponse = {
    tbsBytes: Uint8Array;
    signatureAlgorithm: import("./x509.js").AlgorithmId;
    signature: Uint8Array;
    responderId: {
        kind: "name";
        nameBytes: Uint8Array;
    } | {
        kind: "key";
        keyHash: Uint8Array;
    };
    /**
     * epoch ms
     */
    producedAt: number;
    singles: OcspSingleResponse[];
    certs: import("./x509.js").Certificate[];
};
export type OcspResponse = {
    responseStatus: number;
    responseStatusName: string;
    /**
     * null iff responseStatus !== 0
     */
    basic: OcspBasicResponse | null;
};
/**
 * Validated issuer of the certificate under check.
 */
export type OcspIssuer = {
    /**
     * exact subject Name DER
     */
    subjectBytes: Uint8Array;
    /**
     * SubjectPublicKeyInfo DER
     */
    spkiDer: Uint8Array;
    /**
     * pre-parsed SPKI
     */
    spki?: import("./x509.js").Spki | undefined;
    subjectText: string;
};
/**
 * Verified `good` staple metadata. Any other outcome throws.
 */
export type OcspVerdict = {
    status: "good";
    /**
     * epoch ms
     */
    producedAt: number;
    /**
     * epoch ms
     */
    thisUpdate: number;
    /**
     * epoch ms
     */
    nextUpdate: number | null;
    delegated: boolean;
};
