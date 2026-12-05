/**
 * Parse a cookie date per RFC 6265 s5.1.1, rejecting nonexistent calendar dates (e.g. Feb 30).
 * @param {string} s
 * @returns {number | null} epoch milliseconds UTC, or null
 */
export function parseCookieDate(s: string): number | null;
/**
 * RFC 6265 s5.1.4 default path.
 * @param {string} requestPath
 * @returns {string}
 */
export function defaultPath(requestPath: string): string;
/**
 * RFC 6265 s5.1.4 path-match.
 * @param {string} requestPath
 * @param {string} cookiePath
 * @returns {boolean}
 */
export function pathMatches(requestPath: string, cookiePath: string): boolean;
/**
 * RFC 6265 s5.1.3 domain-match: exact or host ends with '.' + domain.
 * @param {string} host
 * @param {string} cookieDomain
 * @returns {boolean}
 */
export function domainMatches(host: string, cookieDomain: string): boolean;
/**
 * A stored cookie record (live jar state).
 * @typedef {object} Cookie
 * @property {string} name
 * @property {string} value
 * @property {string} domain
 * @property {boolean} hostOnly
 * @property {string} path
 * @property {boolean} secure
 * @property {boolean} httpOnly
 * @property {string | null} sameSite
 * @property {number} expiry epoch ms, or Infinity for session cookies
 * @property {number} creation epoch ms from the injected clock
 * @property {number} seq creation-order tiebreak
 */
/**
 * @typedef {object} CookieJarOptions
 * @property {() => number} [now] injectable clock returning epoch ms
 * @property {number} [maxCookies] global cap, default 3000
 * @property {number} [maxPerDomain] per-domain cap, default 50
 */
export class CookieJar {
    /**
     * @param {CookieJarOptions} [options]
     */
    constructor({ now, maxCookies, maxPerDomain }?: CookieJarOptions);
    /** @private */
    private _now;
    /** @private */
    private _maxCookies;
    /** @private */
    private _maxPerDomain;
    /** @private @type {Map<string, { count: number, byPath: Map<string, Map<string, Cookie>> }>} */
    private _byDomain;
    /** @private */
    private _size;
    /** @private */
    private _rejected;
    /** Count of Set-Cookie values ignored per RFC rules. */
    get rejected(): number;
    get size(): number;
    /** @private */
    private _get;
    /** @private @param {Cookie} cookie */
    private _put;
    /** @private */
    private _delete;
    /**
     * Ingest Set-Cookie values from one response. Rejections are silent and counted in `rejected`.
     * @param {string | URL} url
     * @param {string[]} setCookieValues
     * @returns {void}
     */
    setFromResponse(url: string | URL, setCookieValues: string[]): void;
    /**
     * @private
     * @param {string} host
     * @param {boolean} requestSecure
     * @param {string} requestPath
     * @param {string} setCookie
     * @returns {boolean}
     */
    private _setOne;
    /**
     * Check whether a non-secure Set-Cookie would collide with or shadow a live Secure cookie.
     * @private
     */
    private _hasMatchingSecureCookie;
    /**
     * Purge expired cookies inside one domain bucket.
     * @private
     */
    private _purgeExpiredInBucket;
    /**
     * Enforce per-domain and global caps only when exceeded, purging expired cookies first.
     * @private
     * @param {string} domain
     * @param {number} now
     */
    private _enforceCaps;
    /**
     * Build the Cookie header value for a request URL, or null when no cookie matches.
     * Walks only matching domain suffixes (`O(labels)`).
     * @param {string | URL} url
     * @returns {string | null}
     */
    headerFor(url: string | URL): string | null;
    /**
     * All stored cookies (live records; do not mutate).
     * @returns {Cookie[]}
     */
    entries(): Cookie[];
}
/**
 * A stored cookie record (live jar state).
 */
export type Cookie = {
    name: string;
    value: string;
    domain: string;
    hostOnly: boolean;
    path: string;
    secure: boolean;
    httpOnly: boolean;
    sameSite: string | null;
    /**
     * epoch ms, or Infinity for session cookies
     */
    expiry: number;
    /**
     * epoch ms from the injected clock
     */
    creation: number;
    /**
     * creation-order tiebreak
     */
    seq: number;
};
export type CookieJarOptions = {
    /**
     * injectable clock returning epoch ms
     */
    now?: (() => number) | undefined;
    /**
     * global cap, default 3000
     */
    maxCookies?: number | undefined;
    /**
     * per-domain cap, default 50
     */
    maxPerDomain?: number | undefined;
};
