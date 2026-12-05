/** @typedef {import('./proxy/index.js').ConnectFn} ConnectFn */
/** @typedef {import('./proxy/index.js').Duplex} Duplex */
/**
 * @typedef {object} ResolveConnectOptions
 * @property {ConnectFn} [connect] an already-obtained socket factory, returned as-is
 * @property {string[]} [specifiers] module specifiers to try in order
 * @property {(specifier: string) => Promise<object>} [importModule] dynamic importer override
 * @property {string} [exportName] export to read off each module (default 'connect')
 */
/**
 * Check whether `value` is callable like a socket factory.
 * @param {unknown} value
 * @returns {value is ConnectFn}
 */
export function isConnectFn(value: unknown): value is ConnectFn;
/**
 * Resolve a ConnectFn from `options.connect` or the first module in `options.specifiers`
 * that exports a callable `exportName`.
 * @param {ResolveConnectOptions} [options]
 * @returns {Promise<ConnectFn>}
 */
export function resolveConnect(options?: ResolveConnectOptions): Promise<ConnectFn>;
/**
 * Flatten a runtime socket (whose `readable`/`writable` may be prototype accessors) into a
 * spread-safe plain duplex object.
 * @param {Duplex} socket
 * @returns {Duplex}
 */
export function normaliseSocket(socket: Duplex): Duplex;
/**
 * Wrap a ConnectFn so every socket it returns is flattened by {@link normaliseSocket}.
 * @param {ConnectFn} connect
 * @returns {ConnectFn}
 */
export function normalisingConnect(connect: ConnectFn): ConnectFn;
export type ConnectFn = import("./proxy/index.js").ConnectFn;
export type Duplex = import("./proxy/index.js").Duplex;
export type ResolveConnectOptions = {
    /**
     * an already-obtained socket factory, returned as-is
     */
    connect?: import("./proxy/index.js").ConnectFn | undefined;
    /**
     * module specifiers to try in order
     */
    specifiers?: string[] | undefined;
    /**
     * dynamic importer override
     */
    importModule?: ((specifier: string) => Promise<object>) | undefined;
    /**
     * export to read off each module (default 'connect')
     */
    exportName?: string | undefined;
};
