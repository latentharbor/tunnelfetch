/**
 * Parse an IP literal (IPv4 dotted-quad or IPv6, optionally `[bracketed]` for IPv6 only).
 * @param {string} text
 * @returns {Uint8Array | null}
 */
export function parseIp(text: string): Uint8Array | null;
/**
 * Verify that `cert` matches `hostname`. Throws CERT_NAME_MISMATCH on any non-match.
 * @param {import('./x509.js').Certificate} cert
 * @param {string} hostname DNS name (A-label form) or IP literal
 * @returns {void}
 */
export function matchesIdentity(cert: import("./x509.js").Certificate, hostname: string): void;
/**
 * RFC 5280 s4.2.1.10 dNSName subtree match at a label boundary.
 * @param {string} name
 * @param {string} base
 * @returns {boolean}
 */
export function dnsWithinSubtree(name: string, base: string): boolean;
/**
 * Check whether a SAN dNSName violates an excluded dNSName subtree.
 * Rejects both direct subtree membership and wildcards `*.rest` that cover any excluded name.
 * @param {string} name
 * @param {string} base
 * @returns {boolean}
 */
export function dnsExcludedBySubtree(name: string, base: string): boolean;
/**
 * iPAddress subtree match: same address family and `(ip & mask) === (addr & mask)`.
 * @param {Uint8Array} ip
 * @param {Uint8Array} addr
 * @param {Uint8Array} mask
 * @returns {boolean}
 */
export function ipWithinSubtree(ip: Uint8Array, addr: Uint8Array, mask: Uint8Array): boolean;
