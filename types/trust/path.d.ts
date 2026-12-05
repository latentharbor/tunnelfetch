/**
 * Strip a parsed certificate down to a normalised trust anchor.
 * @param {import('./x509.js').Certificate} cert
 * @returns {TrustAnchor}
 */
export function anchorFromCertificate(cert: import("./x509.js").Certificate): TrustAnchor;
/**
 * Verify `cert`'s signature over its original TBS bytes with the signer's public key.
 * Shared by certificate path validation and stapled OCSP verification.
 *
 * @param {{ tbsBytes: Uint8Array, signature: Uint8Array,
 *           signatureAlgorithm: import('./x509.js').AlgorithmId,
 *           subject: { text: string } }} cert
 * @param {Uint8Array} issuerSpkiDer
 * @param {string} issuerText
 * @param {import('./x509.js').Spki} [parsedIssuerSpki]
 * @returns {Promise<void>}
 */
export function verifySignedObject(cert: {
    tbsBytes: Uint8Array;
    signature: Uint8Array;
    signatureAlgorithm: import("./x509.js").AlgorithmId;
    subject: {
        text: string;
    };
}, issuerSpkiDer: Uint8Array, issuerText: string, parsedIssuerSpki?: import("./x509.js").Spki): Promise<void>;
/**
 * Build and validate a certification path. Throws a typed CertificateError on any failure.
 *
 * @param {object} opts
 * @param {Array<Uint8Array | import('./x509.js').Certificate>} opts.chain DER or parsed certs, leaf first
 * @param {AnchorLike[] | AnchorSource} opts.anchors trust anchors, or an indexed anchor source
 * @param {string | null} [opts.hostname] identity to require of the leaf; omit to skip
 * @param {number} [opts.now] epoch ms
 * @param {number} [opts.maxPathLength] cap on path certificates (default 10)
 * @returns {Promise<{ leaf: import('./x509.js').Certificate,
 *   path: import('./x509.js').Certificate[], anchor: TrustAnchor }>}
 */
export function validatePath({ chain, anchors, hostname, now, maxPathLength, }: {
    chain: Array<Uint8Array | import("./x509.js").Certificate>;
    anchors: AnchorLike[] | AnchorSource;
    hostname?: string | null | undefined;
    now?: number | undefined;
    maxPathLength?: number | undefined;
}): Promise<{
    leaf: import("./x509.js").Certificate;
    path: import("./x509.js").Certificate[];
    anchor: TrustAnchor;
}>;
/**
 * Normalised RFC 5280 s6.1.1 trust anchor (validity bounds recorded, not enforced).
 */
export type TrustAnchor = {
    /**
     * exact subject DN DER
     */
    subjectBytes: Uint8Array;
    subjectText: string;
    spkiDer: Uint8Array;
    spki: import("./x509.js").Spki;
    subjectKeyIdentifier: Uint8Array | null;
    nameConstraints: import("./x509.js").NameConstraints | null;
    pathLenConstraint: number | null;
    extendedKeyUsage: ReadonlyArray<string> | null;
    notBefore: number | null;
    notAfter: number | null;
};
/**
 * Anchor record accepted by {@link validatePath}.
 */
export type AnchorRecord = {
    subjectBytes: Uint8Array;
    spkiDer: Uint8Array;
    spki?: import("./x509.js").Spki | undefined;
    subjectText?: string | undefined;
    subjectKeyIdentifier?: Uint8Array<ArrayBufferLike> | null | undefined;
    nameConstraints?: import("./x509.js").NameConstraints | null | undefined;
    nameConstraintsBytes?: Uint8Array<ArrayBufferLike> | null | undefined;
    pathLenConstraint?: number | null | undefined;
    extendedKeyUsage?: readonly string[] | null | undefined;
    notBefore?: number | null | undefined;
    notAfter?: number | null | undefined;
};
export type AnchorLike = Uint8Array | import("./x509.js").Certificate | AnchorRecord;
/**
 * Indexed trust-anchor lookup used by path building.
 */
export type AnchorSource = {
    forIssuer: (subjectDn: Uint8Array) => AnchorLike[] | Promise<AnchorLike[]>;
};
