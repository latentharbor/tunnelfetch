// Obtaining the host runtime's raw-socket factory.

import { ConfigError, codes } from './errors.js';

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
export function isConnectFn(value) {
  return typeof value === 'function';
}

/**
 * Resolve a ConnectFn from `options.connect` or the first module in `options.specifiers`
 * that exports a callable `exportName`.
 * @param {ResolveConnectOptions} [options]
 * @returns {Promise<ConnectFn>}
 */
export async function resolveConnect(options = {}) {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      `resolveConnect options must be an object, got ${describe(options)}`,
    );
  }
  const { connect, specifiers = [], importModule = defaultImport, exportName = 'connect' } = options;

  if (connect !== undefined && connect !== null) {
    if (!isConnectFn(connect)) {
      throw new ConfigError(
        codes.CONFIG_INVALID,
        `connect must be a function returning { readable, writable, opened?, close? }, got ${describe(connect)}`,
      );
    }
    return connect;
  }

  if (!Array.isArray(specifiers)) {
    throw new ConfigError(codes.CONFIG_INVALID, 'specifiers must be an array of module specifiers');
  }
  if (typeof importModule !== 'function') {
    throw new ConfigError(codes.CONFIG_INVALID, 'importModule must be a function');
  }
  if (typeof exportName !== 'string' || exportName === '') {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      `exportName must be a non-empty string, got ${describe(exportName)}`,
    );
  }

  /** @type {string[]} */
  const tried = [];
  for (const specifier of specifiers) {
    if (typeof specifier !== 'string' || specifier === '') {
      throw new ConfigError(
        codes.CONFIG_INVALID,
        `specifiers must be non-empty strings, got ${describe(specifier)}`,
      );
    }
    let mod;
    try {
      mod = await importModule(specifier);
    } catch (cause) {
      tried.push(`${specifier}: not importable (${cause?.message ?? cause})`);
      continue;
    }
    const candidate = mod?.[exportName] ?? mod?.default?.[exportName];
    if (isConnectFn(candidate)) return candidate;
    tried.push(`${specifier}: imported, but has no callable "${exportName}" export`);
  }

  throw new ConfigError(
    codes.CONFIG_UNSATISFIABLE,
    'no socket factory could be resolved. Supply `connect` directly — the raw-TCP socket factory ' +
      'of the host runtime, returning { readable, writable, opened?, close? } — or name a module ' +
      'that exports one. ' +
      (tried.length ? `Tried:\n  ${tried.join('\n  ')}` : 'No specifiers were given.'),
    { tried },
  );
}

/**
 * Flatten a runtime socket (whose `readable`/`writable` may be prototype accessors) into a
 * spread-safe plain duplex object.
 * @param {Duplex} socket
 * @returns {Duplex}
 */
export function normaliseSocket(socket) {
  if (!socket || typeof socket !== 'object') {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      `connect must return a socket object, got ${describe(socket)}`,
    );
  }
  const { readable, writable } = socket;
  if (!readable || typeof readable.getReader !== 'function') {
    throw new ConfigError(codes.CONFIG_INVALID, 'socket has no ReadableStream `readable`');
  }
  if (!writable || typeof writable.getWriter !== 'function') {
    throw new ConfigError(codes.CONFIG_INVALID, 'socket has no WritableStream `writable`');
  }
  return {
    readable,
    writable,
    opened: socket.opened,
    close: () => socket.close?.(),
  };
}

/**
 * Wrap a ConnectFn so every socket it returns is flattened by {@link normaliseSocket}.
 * @param {ConnectFn} connect
 * @returns {ConnectFn}
 */
export function normalisingConnect(connect) {
  if (!isConnectFn(connect)) {
    throw new ConfigError(codes.CONFIG_INVALID, `connect must be a function, got ${describe(connect)}`);
  }
  return (addr, opts) => normaliseSocket(connect(addr, opts));
}

/** @private */
function defaultImport(specifier) {
  return import(specifier);
}

/** @private */
function describe(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'an array';
  const t = typeof value;
  return t === 'object' ? 'an object' : t === 'string' ? JSON.stringify(value) : t;
}
