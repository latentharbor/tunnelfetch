/**
 * @typedef {object} DirectOptions
 * @property {{ hostname: string, port: number }} target
 * @property {import('./index.js').ConnectFn} connect injected socket factory
 * @property {AbortSignal} [signal]
 */
/**
 * Dial `target` directly with `secureTransport: 'off'`.
 * @param {DirectOptions} args
 * @returns {Promise<import('./index.js').Duplex>}
 */
export function openDirect({ target, connect, signal }: DirectOptions): Promise<import("./index.js").Duplex>;
export type DirectOptions = {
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
