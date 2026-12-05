/** Where these anchors came from. */
export const provenance: Readonly<{
    source: "ccadb:IncludedRootsPEMTxt?TrustBitsInclude=Websites";
    retrievedAt: "2026-12-05";
    upstreamSha256: "4d5d68b49a30f7a28efb573a9dce4fbe54a91dd99cf53419fbf783638e39b852";
    anchorCount: 112;
}>;
export namespace systemAnchors {
    /**
     * @param {Uint8Array} dnBytes exact subject DN DER of the issuer being resolved
     * @returns {StoredAnchor[]}
     */
    function forIssuer(dnBytes: Uint8Array): StoredAnchor[];
}
export type PackedAnchor = {
    name: string;
    s: string;
    spki: string;
    ski: string | null;
    nc: string | null;
    nb: number;
    na: number;
};
export type StoredAnchor = {
    subjectText: string;
    subjectBytes: Uint8Array;
    spkiDer: Uint8Array;
    spki: import("./x509.js").Spki;
    subjectKeyIdentifier: Uint8Array | null;
    nameConstraintsBytes: Uint8Array | null;
    notBefore: number;
    notAfter: number;
};
