/**
 * Normalise a proxy spec (URL string or config object). Returns null for absent/empty specs.
 * Normalised outputs carry a private brand so repeated calls return in O(1) while externally
 * frozen caller objects are still validated.
 * @param {string | ProxyConfig | null | undefined} spec
 * @returns {ProxyConfig | null}
 */
export function parseProxy(spec: string | ProxyConfig | null | undefined): ProxyConfig | null;
/**
 * Open a byte tunnel to `target`, through `proxy` if given.
 * @param {object} args
 * @param {ProxyConfig | string | null} [args.proxy]
 * @param {{hostname: string, port: number}} args.target
 * @param {ConnectFn} args.connect
 * @param {AbortSignal} [args.signal]
 * @param {object} [args.limits]
 * @returns {Promise<Duplex & { proxied: boolean }>}
 */
export function openTunnel({ proxy, target, connect, signal, limits }: {
    proxy?: string | ProxyConfig | null | undefined;
    target: {
        hostname: string;
        port: number;
    };
    connect: ConnectFn;
    signal?: AbortSignal | undefined;
    limits?: object | undefined;
}): Promise<Duplex & {
    proxied: boolean;
}>;
export type Duplex = {
    readable: ReadableStream<Uint8Array>;
    writable: WritableStream<Uint8Array>;
    opened?: Promise<unknown>;
    close?: () => Promise<void>;
};
export type ConnectFn = (addr: {
    hostname: string;
    port: number;
}, opts?: {
    secureTransport?: "off" | "on" | "starttls";
    allowHalfOpen?: boolean;
}) => Duplex;
export type ProxyConfig = {
    protocol: "http" | "https" | "socks5" | "socks5h";
    hostname: string;
    port: number;
    username?: string;
    password?: string;
    proxyConnection?: string | null;
};
import { quietClose } from '../util/bytes.js';
import { openDirect } from './direct.js';
import { openHttpConnect } from './http-connect.js';
import { openSocks5 } from './socks5.js';
export { quietClose as closeQuietly, openDirect, openHttpConnect, openSocks5 };
