/**
 * Establish a CONNECT tunnel through an http/https proxy.
 * @param {HttpConnectOptions} args
 * @returns {Promise<ProxyTunnel>}
 */
export function openHttpConnect({ proxy, target, connect, signal, limits }: HttpConnectOptions): Promise<ProxyTunnel>;
export type ProxyTunnel = import("./index.js").Duplex & {
    socket: import("./index.js").Duplex;
};
export type HttpConnectOptions = {
    /**
     * protocol 'http' or 'https'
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
    /**
     * CONNECT reply head cap, default 32768
     */
    limits?: {
        maxProxyReplyBytes?: number;
    } | undefined;
};
