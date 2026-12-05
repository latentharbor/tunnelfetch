/**
 * Recover caller header order and casing before `Request` normalises them away.
 * Returns null when the input was already a `Headers` or `Request` instance.
 *
 * @param {RequestInfo | URL} input
 * @param {RequestInit} [init]
 * @returns {Array<[string, string]> | null}
 */
export function callerHeaderOrder(input: RequestInfo | URL, init?: RequestInit): Array<[string, string]> | null;
/** Default request header order matching curl 8.21.0; `'*'` marks where unnamed headers go. */
export const CURL_HEADER_ORDER: readonly string[];
/**
 * Ordered, case-preserving HTTP header list with case-insensitive lookup and cached lowercased names.
 */
export class OrderedHeaders {
    /** @param {OrderedHeaders | Headers | Iterable<[string, string]> | Record<string, string> | null} [init] */
    constructor(init?: OrderedHeaders | Headers | Iterable<[string, string]> | Record<string, string> | null);
    /** @private @type {Array<[string, string, string]>} [name, value, lowerName] */
    private _entries;
    /** @private @param {string} lower */
    private _indexOf;
    /** @param {string} name @returns {boolean} */
    has(name: string): boolean;
    /**
     * Comma-joined when a field appears more than once, matching `Headers.get`.
     * @param {string} name
     * @returns {string | null}
     */
    get(name: string): string | null;
    /**
     * Replace in place when already present (preserving position and collapsing duplicates).
     * @param {string} name
     * @param {string} value
     */
    set(name: string, value: string): void;
    /**
     * @param {string} name
     * @param {string} value
     */
    append(name: string, value: string): void;
    /** @param {string} name */
    delete(name: string): void;
    /**
     * Stable-sort fields according to `order` (`'*'` positions unnamed headers in arrival order).
     * @param {readonly string[]} order
     */
    reorder(order: readonly string[]): void;
    /** @returns {OrderedHeaders} */
    clone(): OrderedHeaders;
    /** @returns {Array<[string, string]>} names as written, in order */
    entries(): Array<[string, string]>;
    /** @returns {Array<[string, string]>} lowercased names, for HTTP/2 (RFC 9113 s8.2.1) */
    lowercased(): Array<[string, string]>;
    [Symbol.iterator](): ArrayIterator<[string, string]>;
}
