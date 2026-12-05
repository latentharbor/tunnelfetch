/**
 * A trust anchor as supplied by a caller: PEM text or raw DER.
 * @typedef {string | Uint8Array} AnchorInput
 */
/**
 * Revocation policy for verifying modes: `'staple'` tolerates missing staples (unless the leaf
 * asserts RFC 7633 Must-Staple) while verifying any staple present; `'require-staple'` requires
 * a valid staple on every handshake. Verified `revoked`/`unknown` verdicts are always fatal.
 * @typedef {'staple' | 'require-staple'} RevocationPolicy
 */
/**
 * Verify against the bundled CCADB root store. The default.
 * @typedef {{ mode?: 'system', revocation?: RevocationPolicy }} SystemTrust
 */
/**
 * Verify against exactly these anchors and nothing else.
 * @typedef {{ mode: 'anchors', anchors: AnchorInput[],
 *             revocation?: RevocationPolicy }} AnchorsTrust
 */
/**
 * Full path validation plus an SPKI SHA-256 pin match on the validated path or its anchor.
 * @typedef {{ mode: 'pinned', pins: string[], anchors?: AnchorInput[],
 *             revocation?: RevocationPolicy }} PinnedTrust
 */
/**
 * No path validation. Requires `insecureAcceptAnyCertificate: true`. Optional `pins` checks
 * pin-only trust against the leaf certificate's SPKI (never unverified chain certificates).
 * @typedef {{ mode: 'none', insecureAcceptAnyCertificate: true, pins?: string[] }} NoTrust
 */
/**
 * Caller-supplied policy callback. Returning accepts; throwing rejects.
 * @typedef {{ mode: 'custom',
 *             verify: (chain: ParsedCertificate[], hostname: string,
 *                      details?: { ocspResponse: Uint8Array | null })
 *               => void | Promise<void> }} CustomTrust
 */
/**
 * Discriminated trust policy union.
 * @typedef {SystemTrust | AnchorsTrust | PinnedTrust | NoTrust | CustomTrust} TrustConfig
 */
/**
 * A parsed certificate returned by `verifyChain`.
 * @typedef {object} ParsedCertificate
 * @property {Uint8Array} der the original bytes, never re-encoded
 * @property {Uint8Array} tbsBytes exact TBSCertificate slice the signature covers
 * @property {{ spkiDer: Uint8Array, algorithmOid: string, keyBytes: Uint8Array }} spki
 * @property {{ text: string }} subject
 * @property {{ text: string }} issuer
 * @property {number} notBefore epoch ms
 * @property {number} notAfter epoch ms
 * @property {{ dns: string[], ip: Uint8Array[], uri: string[], email: string[] }} subjectAltNames
 */
/**
 * Verify a TLS-delivered certificate chain for `hostname`.
 *
 * @param {object} opts
 * @param {Uint8Array[]} opts.chain DER certificates, leaf first
 * @param {string} opts.hostname identity from the request URL (DNS name or IP literal)
 * @param {TrustConfig} [opts.trust] verification policy (defaults to bundled roots)
 * @param {number} [opts.now] epoch ms
 * @param {Uint8Array | null} [opts.ocspResponse] stapled DER OCSPResponse, if present
 * @returns {Promise<ParsedCertificate>} parsed leaf certificate; every failure throws
 */
export function verifyChain({ chain, hostname, trust, now, ocspResponse, }: {
    chain: Uint8Array[];
    hostname: string;
    trust?: TrustConfig | undefined;
    now?: number | undefined;
    ocspResponse?: Uint8Array<ArrayBufferLike> | null | undefined;
}): Promise<ParsedCertificate>;
export { matchesIdentity } from "./name.js";
/**
 * A trust anchor as supplied by a caller: PEM text or raw DER.
 */
export type AnchorInput = string | Uint8Array;
/**
 * Revocation policy for verifying modes: `'staple'` tolerates missing staples (unless the leaf
 * asserts RFC 7633 Must-Staple) while verifying any staple present; `'require-staple'` requires
 * a valid staple on every handshake. Verified `revoked`/`unknown` verdicts are always fatal.
 */
export type RevocationPolicy = "staple" | "require-staple";
/**
 * Verify against the bundled CCADB root store. The default.
 */
export type SystemTrust = {
    mode?: "system";
    revocation?: RevocationPolicy;
};
/**
 * Verify against exactly these anchors and nothing else.
 */
export type AnchorsTrust = {
    mode: "anchors";
    anchors: AnchorInput[];
    revocation?: RevocationPolicy;
};
/**
 * Full path validation plus an SPKI SHA-256 pin match on the validated path or its anchor.
 */
export type PinnedTrust = {
    mode: "pinned";
    pins: string[];
    anchors?: AnchorInput[];
    revocation?: RevocationPolicy;
};
/**
 * No path validation. Requires `insecureAcceptAnyCertificate: true`. Optional `pins` checks
 * pin-only trust against the leaf certificate's SPKI (never unverified chain certificates).
 */
export type NoTrust = {
    mode: "none";
    insecureAcceptAnyCertificate: true;
    pins?: string[];
};
/**
 * Caller-supplied policy callback. Returning accepts; throwing rejects.
 */
export type CustomTrust = {
    mode: "custom";
    verify: (chain: ParsedCertificate[], hostname: string, details?: {
        ocspResponse: Uint8Array | null;
    }) => void | Promise<void>;
};
/**
 * Discriminated trust policy union.
 */
export type TrustConfig = SystemTrust | AnchorsTrust | PinnedTrust | NoTrust | CustomTrust;
/**
 * A parsed certificate returned by `verifyChain`.
 */
export type ParsedCertificate = {
    /**
     * the original bytes, never re-encoded
     */
    der: Uint8Array;
    /**
     * exact TBSCertificate slice the signature covers
     */
    tbsBytes: Uint8Array;
    spki: {
        spkiDer: Uint8Array;
        algorithmOid: string;
        keyBytes: Uint8Array;
    };
    subject: {
        text: string;
    };
    issuer: {
        text: string;
    };
    /**
     * epoch ms
     */
    notBefore: number;
    /**
     * epoch ms
     */
    notAfter: number;
    subjectAltNames: {
        dns: string[];
        ip: Uint8Array[];
        uri: string[];
        email: string[];
    };
};
export { parseCertificate, decodePem } from "./x509.js";
export { validatePath, anchorFromCertificate } from "./path.js";
export { verifyOcspStaple, parseOcspResponse } from "./ocsp.js";
export { systemAnchors, provenance as rootStoreProvenance } from "./roots.js";
