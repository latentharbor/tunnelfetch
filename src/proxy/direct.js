// Direct (no-proxy) socket dial.

import { dialSocket } from './tunnel.js';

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
export function openDirect({ target, connect, signal }) {
  const label = `${target.hostname}:${target.port}`;
  return dialSocket({
    hostname: target.hostname,
    port: target.port,
    connect,
    secureTransport: 'off',
    signal,
    label,
    wrapOpenError: true,
    detail: { target: label },
  });
}
