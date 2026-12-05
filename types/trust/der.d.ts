/**
 * One decoded tag-length-value element, as byte ranges into the original buffer.
 * @typedef {object} Tlv
 * @property {number} cls tag class, per {@link CLS}
 * @property {boolean} constructed
 * @property {number} tag tag number, high-tag-number form already decoded
 * @property {number} start offset of the first header byte
 * @property {number} headerLen tag + length octets
 * @property {number} contentStart
 * @property {number} contentEnd
 * @property {number} end one past the element; equals contentEnd for every legal DER element
 */
/**
 * Describe a tag for error messages: "SEQUENCE", "[0]", "APPLICATION 3".
 * @param {number} cls
 * @param {number} tag
 * @returns {string}
 */
export function tagName(cls: number, tag: number): string;
/**
 * @param {number} offset
 * @param {string} message
 * @returns {CertificateError}
 */
export function parseError(offset: number, message: string): CertificateError;
/**
 * Read one TLV starting at `offset` as byte ranges into `bytes`.
 * @param {Uint8Array} bytes
 * @param {number} offset
 * @returns {Tlv}
 */
export function readTlv(bytes: Uint8Array, offset: number): Tlv;
/**
 * Assert a TLV has the given shape, throwing a descriptive DER error on mismatch.
 * @param {Tlv} tlv
 * @param {{ cls?: number, tag: number, constructed?: boolean }} shape
 * @param {string} what
 * @returns {Tlv}
 */
export function expectTlv(tlv: Tlv, { cls, tag, constructed }: {
    cls?: number;
    tag: number;
    constructed?: boolean;
}, what: string): Tlv;
/**
 * Read a TLV and require it to be a constructed SEQUENCE.
 * @param {Uint8Array} bytes
 * @param {number} offset
 * @param {string} [what]
 * @returns {Tlv}
 */
export function readSequence(bytes: Uint8Array, offset: number, what?: string): Tlv;
/**
 * Parse the immediate children of a constructed element, requiring them to fill it exactly.
 * @param {Uint8Array} bytes
 * @param {Tlv} tlv
 * @param {string} [what]
 * @returns {Tlv[]}
 */
export function children(bytes: Uint8Array, tlv: Tlv, what?: string): Tlv[];
/**
 * Read the single top-level element and reject trailing bytes after it.
 * @param {Uint8Array} bytes
 * @param {string} [what]
 * @returns {Tlv}
 */
export function readAll(bytes: Uint8Array, what?: string): Tlv;
/**
 * Read a single top-level constructed SEQUENCE and reject trailing bytes.
 * @param {Uint8Array} bytes
 * @param {string} [what]
 * @returns {Tlv}
 */
export function readAllSequence(bytes: Uint8Array, what?: string): Tlv;
/**
 * Unwrap an EXPLICIT context-tagged wrapper: requires constructed and exactly one inner TLV.
 * @param {Uint8Array} bytes
 * @param {Tlv} wrap
 * @param {string} what
 * @returns {Tlv}
 */
export function readExplicit(bytes: Uint8Array, wrap: Tlv, what: string): Tlv;
/**
 * Read an EXPLICIT-wrapped `SEQUENCE OF Extension`, rejecting empty lists, explicit
 * `critical FALSE`, and duplicate OIDs.
 * @param {Uint8Array} bytes
 * @param {Tlv} wrapper
 * @param {string} [what]
 * @returns {Array<{ oid: string, critical: boolean, valueBytes: Uint8Array, tlv: Tlv }>}
 */
export function readExtensions(bytes: Uint8Array, wrapper: Tlv, what?: string): Array<{
    oid: string;
    critical: boolean;
    valueBytes: Uint8Array;
    tlv: Tlv;
}>;
/**
 * INTEGER: enforces DER minimality; `value` is null when negative or wider than safe JS integers.
 * @param {Uint8Array} bytes
 * @param {Tlv} tlv
 * @param {string} [what]
 * @returns {{ bytes: Uint8Array, value: number | null, negative: boolean }}
 */
export function readInteger(bytes: Uint8Array, tlv: Tlv, what?: string): {
    bytes: Uint8Array;
    value: number | null;
    negative: boolean;
};
/**
 * OBJECT IDENTIFIER to dotted string. Rejects non-minimal base-128 sub-identifiers and overflows.
 * @param {Uint8Array} bytes
 * @param {Tlv} tlv
 * @param {string} [what]
 * @returns {string}
 */
export function readOid(bytes: Uint8Array, tlv: Tlv, what?: string): string;
/**
 * BIT STRING: unused-bit count + payload, enforcing zero padding bits.
 * @param {Uint8Array} bytes
 * @param {Tlv} tlv
 * @param {string} [what]
 * @returns {{ unusedBits: number, bytes: Uint8Array }}
 */
export function readBitString(bytes: Uint8Array, tlv: Tlv, what?: string): {
    unusedBits: number;
    bytes: Uint8Array;
};
/**
 * BOOLEAN. DER requires exactly 0x00 or 0xff.
 * @param {Uint8Array} bytes
 * @param {Tlv} tlv
 * @param {string} [what]
 * @returns {boolean}
 */
export function readBoolean(bytes: Uint8Array, tlv: Tlv, what?: string): boolean;
/**
 * UTCTime (RFC 5280 s4.1.2.5.1): YYMMDDHHMMSSZ, pivot at 50.
 * @param {Uint8Array} bytes
 * @param {Tlv} tlv
 * @param {string} [what]
 * @returns {number} epoch ms UTC
 */
export function readUtcTime(bytes: Uint8Array, tlv: Tlv, what?: string): number;
/**
 * GeneralizedTime (RFC 5280 s4.1.2.5.2): YYYYMMDDHHMMSSZ, no fractional seconds.
 * @param {Uint8Array} bytes
 * @param {Tlv} tlv
 * @param {string} [what]
 * @returns {number} epoch ms UTC
 */
export function readGeneralizedTime(bytes: Uint8Array, tlv: Tlv, what?: string): number;
/**
 * Either UTCTime or GeneralizedTime.
 * @param {Uint8Array} bytes
 * @param {Tlv} tlv
 * @param {string} [what]
 * @returns {number} epoch ms UTC
 */
export function readTime(bytes: Uint8Array, tlv: Tlv, what?: string): number;
/**
 * Decode a primitive universal ASN.1 string, enforcing each type's alphabet.
 * @param {Uint8Array} bytes
 * @param {Tlv} tlv
 * @param {string} [what]
 * @returns {string}
 */
export function readString(bytes: Uint8Array, tlv: Tlv, what?: string): string;
/**
 * Convert DER ECDSA-Sig-Value (`SEQUENCE { r, s }`) to fixed-width `r||s` for WebCrypto.
 * @param {Uint8Array} sig DER ECDSA-Sig-Value
 * @param {number} orderLen byte width of the curve order (32 / 48 / 66)
 * @param {(why: string) => Error} onInvalid error factory for the calling layer
 * @returns {Uint8Array}
 */
export function ecdsaDerToRaw(sig: Uint8Array, orderLen: number, onInvalid: (why: string) => Error): Uint8Array;
export namespace TAG {
    let BOOLEAN: number;
    let INTEGER: number;
    let BIT_STRING: number;
    let OCTET_STRING: number;
    let NULL: number;
    let OID: number;
    let ENUMERATED: number;
    let UTF8_STRING: number;
    let SEQUENCE: number;
    let SET: number;
    let NUMERIC_STRING: number;
    let PRINTABLE_STRING: number;
    let TELETEX_STRING: number;
    let IA5_STRING: number;
    let UTC_TIME: number;
    let GENERALIZED_TIME: number;
    let VISIBLE_STRING: number;
    let BMP_STRING: number;
}
export namespace CLS {
    let UNIVERSAL: number;
    let APPLICATION: number;
    let CONTEXT: number;
    let PRIVATE: number;
}
/** The content bytes of a TLV, as a subarray of the original buffer. */
/** @type {(bytes: Uint8Array, tlv: Tlv) => Uint8Array} */
export const content: (bytes: Uint8Array, tlv: Tlv) => Uint8Array;
/** The full element (tag + length + content), as a subarray of the original buffer. */
/** @type {(bytes: Uint8Array, tlv: Tlv) => Uint8Array} */
export const element: (bytes: Uint8Array, tlv: Tlv) => Uint8Array;
/**
 * One decoded tag-length-value element, as byte ranges into the original buffer.
 */
export type Tlv = {
    /**
     * tag class, per {@link CLS}
     */
    cls: number;
    constructed: boolean;
    /**
     * tag number, high-tag-number form already decoded
     */
    tag: number;
    /**
     * offset of the first header byte
     */
    start: number;
    /**
     * tag + length octets
     */
    headerLen: number;
    contentStart: number;
    contentEnd: number;
    /**
     * one past the element; equals contentEnd for every legal DER element
     */
    end: number;
};
import { CertificateError } from '../errors.js';
