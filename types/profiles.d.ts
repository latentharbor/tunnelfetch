/**
 * Fold a profile into Client options, failing closed if any declared requirement is unmet.
 * Explicit caller options always win over profile defaults.
 * @param {object} options
 * @returns {object}
 */
export function applyProfile(options: object): object;
/**
 * @typedef {object} FingerprintProfile
 * @property {string} name
 * @property {object} [tls] merged into `tls`
 * @property {readonly string[]} [headerOrder]
 * @property {readonly (readonly [number, number])[]} [http2Settings]
 * @property {number} [http2ConnectionWindow]
 * @property {readonly string[]} [http2PseudoHeaderOrder]
 * @property {Readonly<Record<string, 'incremental' | 'without' | 'never'>>} [http2HpackIndexing]
 * @property {Readonly<{ exclusive: boolean, streamDependency: number, weight: number }>} [http2HeadersPriority]
 * @property {readonly (readonly [string, string])[]} [headers] default request headers, in order
 * @property {Readonly<Record<string, unknown>>} [ciphers] bundled cipher implementations
 * @property {Readonly<Record<string, unknown>>} [groups] bundled key-exchange implementations
 * @property {Readonly<Record<string, unknown>>} [decoders] bundled content-encoding decoders
 * @property {readonly string[]} [requires] capabilities required for this identity
 *   (`'cipher:chacha20'`, `'group:x25519mlkem768'`, `'decoder:br'`, `'decoder:zstd'`)
 */
/** curl 8.21.0 / OpenSSL 3.6.3 captured profile (default identity). */
export const curl: Readonly<{
    name: "curl/8.21.0";
    tls: Readonly<{
        alpn: readonly string[];
        extensionOrder: readonly number[];
        grease: false;
    }>;
    headerOrder: readonly string[];
    headers: readonly (readonly string[])[];
    http2Settings: readonly (readonly number[])[];
    http2PseudoHeaderOrder: readonly string[];
    http2HpackIndexing: Readonly<{
        ':path': "without";
    }>;
    requires: readonly never[];
}>;
/**
 * Chrome 150 captured profile declaration (TLS, HTTP/2, headers).
 * Requires ChaCha20, X25519MLKEM768, brotli, and zstd — supply them via options or import the
 * self-contained profile from `tunnelfetch/profile/chrome`.
 */
export const chrome: Readonly<{
    name: "chrome/150";
    tls: Readonly<{
        ciphers: readonly number[];
        groups: readonly number[];
        offerGroups: readonly number[];
        sigSchemes: readonly number[];
        alpn: readonly string[];
        extensionOrder: "shuffle";
        grease: true;
    }>;
    http2Settings: readonly (readonly number[])[];
    http2ConnectionWindow: number;
    http2HpackIndexing: Readonly<{
        ':path': "without";
    }>;
    http2HeadersPriority: Readonly<{
        exclusive: true;
        streamDependency: 0;
        weight: 255;
    }>;
    http2PseudoHeaderOrder: readonly string[];
    headerOrder: readonly string[];
    headers: readonly (readonly string[])[];
    requires: readonly string[];
}>;
/** @type {Record<string, FingerprintProfile>} */
export const profiles: Record<string, FingerprintProfile>;
export type FingerprintProfile = {
    name: string;
    /**
     * merged into `tls`
     */
    tls?: object | undefined;
    headerOrder?: readonly string[] | undefined;
    http2Settings?: readonly (readonly [number, number])[] | undefined;
    http2ConnectionWindow?: number | undefined;
    http2PseudoHeaderOrder?: readonly string[] | undefined;
    http2HpackIndexing?: Readonly<Record<string, "without" | "incremental" | "never">> | undefined;
    http2HeadersPriority?: Readonly<{
        exclusive: boolean;
        streamDependency: number;
        weight: number;
    }> | undefined;
    /**
     * default request headers, in order
     */
    headers?: readonly (readonly [string, string])[] | undefined;
    /**
     * bundled cipher implementations
     */
    ciphers?: Readonly<Record<string, unknown>> | undefined;
    /**
     * bundled key-exchange implementations
     */
    groups?: Readonly<Record<string, unknown>> | undefined;
    /**
     * bundled content-encoding decoders
     */
    decoders?: Readonly<Record<string, unknown>> | undefined;
    /**
     * capabilities required for this identity
     * (`'cipher:chacha20'`, `'group:x25519mlkem768'`, `'decoder:br'`, `'decoder:zstd'`)
     */
    requires?: readonly string[] | undefined;
};
