/**
 * @param {number} status
 * @param {string} [_method]
 * @returns {boolean}
 */
export function shouldRedirect(status: number, _method?: string): boolean;
/**
 * Resolve a Location header against `currentUrl`, enforcing the http(s) scheme allow-list.
 * @param {URL} currentUrl
 * @param {string | null | undefined} location
 * @returns {URL}
 */
export function resolveLocation(currentUrl: URL, location: string | null | undefined): URL;
/**
 * @typedef {Uint8Array | string | ReadableStream<Uint8Array> | null} RedirectBody
 * @typedef {object} RedirectableRequest
 * @property {string} method
 * @property {string | URL} url
 * @property {Headers | OrderedHeaders | Record<string, string>} [headers]
 * @property {RedirectBody} [body]
 */
/**
 * @typedef {object} NextRequest
 * @property {string} method
 * @property {URL} url
 * @property {Headers | OrderedHeaders} headers
 * @property {RedirectBody} body
 */
/**
 * @typedef {object} NextRequestOptions
 * @property {number} [maxRedirects] default 20
 * @property {string[]} [history] shared across every hop of one logical fetch
 */
/**
 * Compute the follow-up request for a redirect response.
 * Preserves `OrderedHeaders` order and casing when provided, strips cross-origin credentials,
 * strips `Referer` on HTTPS->HTTP downgrades, and enforces hop budget and loop detection.
 *
 * @param {RedirectableRequest} current
 * @param {{ status: number, headers: Headers | Record<string, string> }} response
 * @param {NextRequestOptions} [options]
 * @returns {NextRequest}
 */
export function nextRequest(current: RedirectableRequest, response: {
    status: number;
    headers: Headers | Record<string, string>;
}, options?: NextRequestOptions): NextRequest;
export const DEFAULT_MAX_REDIRECTS: 20;
export type RedirectBody = Uint8Array | string | ReadableStream<Uint8Array> | null;
export type RedirectableRequest = {
    method: string;
    url: string | URL;
    headers?: Headers | OrderedHeaders | Record<string, string> | undefined;
    body?: RedirectBody | undefined;
};
export type NextRequest = {
    method: string;
    url: URL;
    headers: Headers | OrderedHeaders;
    body: RedirectBody;
};
export type NextRequestOptions = {
    /**
     * default 20
     */
    maxRedirects?: number | undefined;
    /**
     * shared across every hop of one logical fetch
     */
    history?: string[] | undefined;
};
import { OrderedHeaders } from './header-order.js';
