/**
 * @typedef {object} Socks5Options
 * @property {import('./index.js').ProxyConfig} proxy credentials trigger RFC 1929 user/pass auth
 * @property {{ hostname: string, port: number }} target
 * @property {import('./index.js').ConnectFn} connect injected socket factory
 * @property {AbortSignal} [signal]
 */
/**
 * Establish a SOCKS5 tunnel to `target` through `proxy`.
 * @param {Socks5Options} args
 * @returns {Promise<import('./http-connect.js').ProxyTunnel>}
 */
export function openSocks5({ proxy, target, connect, signal }: Socks5Options): Promise<import("./http-connect.js").ProxyTunnel>;
/**
 * Encode DST.ADDR + DST.PORT, preferring ATYP 0x03 (domain) for non-IP hostnames.
 * @param {{ hostname: string, port: number }} target
 * @returns {Uint8Array}
 */
export function encodeAddress(target: {
    hostname: string;
    port: number;
}): Uint8Array;
/**
 * Parse an IPv6 literal (with optional brackets, zone id, `::` compression, or embedded IPv4)
 * into 16 network-order bytes.
 * @param {string} text
 * @returns {Uint8Array}
 */
export function parseIpv6(text: string): Uint8Array;
export type Socks5Options = {
    /**
     * credentials trigger RFC 1929 user/pass auth
     */
    proxy: import("./index.js").ProxyConfig;
    target: {
        hostname: string;
        port: number;
    };
    /**
     * injected socket factory
     */
    connect: import("./index.js").ConnectFn;
    signal?: AbortSignal | undefined;
};
