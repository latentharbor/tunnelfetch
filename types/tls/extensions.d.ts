/**
 * Encode an extension of arbitrary type and body (used for GREASE).
 * @param {number} type
 * @param {Uint8Array} body
 * @returns {Uint8Array}
 */
export function encodeRawExtension(type: number, body: Uint8Array): Uint8Array;
/**
 * server_name (RFC 6066 s3). Returns null for IP literals (SNI is forbidden for IPs).
 * @param {string} hostname
 * @returns {Uint8Array | null}
 */
export function encodeServerName(hostname: string): Uint8Array | null;
/**
 * status_request (RFC 6066 s8): request a stapled OCSP response.
 * @returns {Uint8Array}
 */
export function encodeStatusRequest(): Uint8Array;
/**
 * @param {number[]} versions in preference order
 * @returns {Uint8Array}
 */
export function encodeSupportedVersions(versions: number[]): Uint8Array;
/**
 * @param {number[]} [groups]
 * @returns {Uint8Array}
 */
export function encodeSupportedGroups(groups?: number[]): Uint8Array;
/**
 * @param {number[]} [schemes]
 * @returns {Uint8Array}
 */
export function encodeSignatureAlgorithms(schemes?: number[]): Uint8Array;
/**
 * key_share entries in ClientHello order (public halves only).
 * @param {Array<{ group: number, keyExchange: Uint8Array }>} shares
 * @returns {Uint8Array}
 */
export function encodeKeyShare(shares: Array<{
    group: number;
    keyExchange: Uint8Array;
}>): Uint8Array;
/**
 * HelloRetryRequest key_share carries a bare group id.
 * @param {number} group
 * @returns {Uint8Array}
 */
export function encodeKeyShareHrr(group: number): Uint8Array;
/**
 * @param {string[]} protocols
 * @returns {Uint8Array}
 */
export function encodeAlpn(protocols: string[]): Uint8Array;
/** psk_key_exchange_modes (RFC 8446 s4.2.9): psk_dhe_ke(1) only for forward secrecy. */
export function encodePskKeyExchangeModes(): Uint8Array<ArrayBufferLike>;
/**
 * pre_shared_key for ClientHello (RFC 8446 s4.2.11) with a zeroed binder placeholder
 * patched by `setPskBinder` after truncating the hello.
 * @param {object} psk
 * @param {Uint8Array} psk.identity
 * @param {number} psk.obfuscatedTicketAge
 * @param {number} psk.binderLen
 * @returns {Uint8Array}
 */
export function encodePreSharedKey({ identity, obfuscatedTicketAge, binderLen }: {
    identity: Uint8Array;
    obfuscatedTicketAge: number;
    binderLen: number;
}): Uint8Array;
/**
 * Trailing ClientHello bytes occupied by the single-binder list (RFC 8446 s4.2.11.2).
 * @param {number} binderLen
 * @returns {number}
 */
export function pskBinderTrailerLength(binderLen: number): number;
/**
 * ServerHello pre_shared_key: bare uint16 selected_identity (RFC 8446 s4.2.11).
 * @param {Uint8Array} data
 * @returns {number}
 */
export function decodeServerPreSharedKey(data: Uint8Array): number;
/** RFC 7627 extended_master_secret. */
export function encodeExtendedMasterSecret(): Uint8Array<ArrayBufferLike>;
/** RFC 5746 empty renegotiation_info. */
export function encodeRenegotiationInfo(): Uint8Array<ArrayBufferLike>;
/** RFC 8422 s5.1.2: uncompressed points only. */
export function encodeEcPointFormats(): Uint8Array<ArrayBufferLike>;
/**
 * @param {Array<Uint8Array | null>} parts
 * @returns {Uint8Array}
 */
export function encodeExtensionBlock(parts: Array<Uint8Array | null>): Uint8Array;
/**
 * Decode an extension block into a Map, rejecting duplicate extension types.
 * @param {Uint8Array} bytes
 * @param {string} where
 * @returns {Map<number, Uint8Array>}
 */
export function decodeExtensionBlock(bytes: Uint8Array, where: string): Map<number, Uint8Array>;
/**
 * RFC 8446 s4.2 / RFC 5246 s7.4.1.4: reject any extension not offered in ClientHello.
 * @param {Map<number, Uint8Array>} received
 * @param {Set<number>} offered
 * @param {string} where
 * @returns {void}
 */
export function rejectUnofferedExtensions(received: Map<number, Uint8Array>, offered: Set<number>, where: string): void;
/**
 * @param {Uint8Array} data
 * @returns {number}
 */
export function decodeSelectedVersion(data: Uint8Array): number;
/**
 * @param {Uint8Array} data
 * @param {string} where
 * @returns {{ group: number, keyExchange: Uint8Array }}
 */
export function decodeKeyShareEntry(data: Uint8Array, where: string): {
    group: number;
    keyExchange: Uint8Array;
};
/**
 * HelloRetryRequest key_share is a bare group id.
 * @param {Uint8Array} data
 * @returns {number}
 */
export function decodeKeyShareHrr(data: Uint8Array): number;
/**
 * @param {Uint8Array} data
 * @returns {string} the single protocol selected by the server (RFC 7301 s3.2)
 */
export function decodeAlpn(data: Uint8Array): string;
/**
 * @param {number} group
 * @param {string} where
 * @returns {import('./constants.js').GroupParams}
 */
export function requireSupportedGroup(group: number, where: string): import("./constants.js").GroupParams;
/**
 * @param {number} scheme
 * @returns {string}
 */
export function describeSigScheme(scheme: number): string;
/**
 * @param {number} version
 * @returns {string}
 */
export function describeVersion(version: number): string;
/**
 * Classify whether a host string is an IP literal (disallowed in SNI).
 * @param {string} host
 * @returns {boolean}
 */
export function isIpLiteral(host: string): boolean;
import { GROUP } from './constants.js';
import { TLS12 } from './constants.js';
import { TLS13 } from './constants.js';
export { GROUP, TLS12, TLS13 };
