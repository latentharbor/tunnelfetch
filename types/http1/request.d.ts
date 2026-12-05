/**
 * @typedef {object} RequestHead
 * @property {string} method RFC 9110 token, sent verbatim
 * @property {string} target pre-encoded request-target
 * @property {Headers | Iterable<[string, string]>} [headers]
 * @property {'1.0' | '1.1'} [httpVersion] default '1.1'
 */
/**
 * Serialise an HTTP/1.x request head, rejecting any input forbidden by RFC 9110 grammar.
 * Pair iterables preserve caller order; Headers instances use their own iteration order.
 * @param {RequestHead} req
 * @returns {Uint8Array}
 */
export function serializeRequestHead({ method, target, headers, httpVersion }: RequestHead): Uint8Array;
export type RequestHead = {
    /**
     * RFC 9110 token, sent verbatim
     */
    method: string;
    /**
     * pre-encoded request-target
     */
    target: string;
    headers?: Headers | Iterable<[string, string]> | undefined;
    /**
     * default '1.1'
     */
    httpVersion?: "1.0" | "1.1" | undefined;
};
