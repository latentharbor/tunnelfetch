// Proxy socket dialling, target validation, abort cleanup, and zero-copy BYOB tunnel streams.

import { ConfigError, ProxyError, codes } from '../errors.js';
import { ByteReader, quietClose } from '../util/bytes.js';

const TUNNEL_CHUNK = 65536;

/**
 * Validate a tunnel target's hostname and port before dialling or composing CONNECT.
 * Rejects C0/DEL control bytes, whitespace, non-ASCII, and URI authority delimiters.
 * @param {{ hostname: string, port: number }} target
 */
export function validateTarget(target) {
  if (!target || typeof target.hostname !== 'string' || !target.hostname) {
    throw new ConfigError(codes.CONFIG_INVALID, 'tunnel target needs a hostname');
  }
  if (!Number.isInteger(target.port) || target.port < 1 || target.port > 65535) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      `tunnel target port ${target.port} is out of range`,
      { port: target.port },
    );
  }
  if (/[\x00-\x1f\x7f\s]/.test(target.hostname)) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      'tunnel target hostname contains whitespace or a control character',
      { hostname: target.hostname },
    );
  }
  if (/[^\x21-\x7e]|[/?#@\\]/.test(target.hostname)) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      'tunnel target hostname contains non-ASCII or disallowed URI delimiter characters',
      { hostname: target.hostname },
    );
  }
}

/**
 * Race an async operation against an AbortSignal, invoking `onAbort` immediately on abort so
 * sockets/readers never leak even when the underlying promise settles late or never settles.
 * @template T
 * @param {AbortSignal | undefined} signal
 * @param {(reason: unknown) => void} onAbort
 * @param {() => Promise<T>} fn
 * @returns {Promise<T>}
 */
export async function raceAbort(signal, onAbort, fn) {
  if (!signal) return fn();
  signal.throwIfAborted?.();
  /** @type {(reason?: unknown) => void} */
  let abortReject;
  const abortPromise = new Promise((_, rej) => {
    abortReject = rej;
  });
  const handler = () => {
    const reason = signal.reason ?? new DOMException('The operation was aborted.', 'AbortError');
    try {
      onAbort(reason);
    } catch {
      /* ignore cleanup failures */
    }
    abortReject(reason);
  };
  signal.addEventListener('abort', handler, { once: true });
  let work;
  try {
    work = Promise.resolve().then(fn);
    work.catch(() => {});
    return await Promise.race([work, abortPromise]);
  } finally {
    signal.removeEventListener('abort', handler);
  }
}

/**
 * Open a raw socket and await `socket.opened` with full AbortSignal leak protection.
 * @param {object} args
 * @param {string} args.hostname
 * @param {number} args.port
 * @param {import('./index.js').ConnectFn} args.connect
 * @param {'off' | 'on' | 'starttls'} args.secureTransport
 * @param {AbortSignal} [args.signal]
 * @param {string} args.label human-readable destination for error messages
 * @param {boolean} [args.wrapOpenError] wrap `opened` failures as PROXY_UNREACHABLE
 * @param {Record<string, unknown>} [args.detail]
 * @returns {Promise<import('./index.js').Duplex>}
 */
export async function dialSocket({
  hostname,
  port,
  connect,
  secureTransport,
  signal,
  label,
  wrapOpenError = false,
  detail,
}) {
  signal?.throwIfAborted?.();
  let socket;
  try {
    socket = connect({ hostname, port }, { secureTransport, allowHalfOpen: false });
  } catch (cause) {
    throw new ProxyError(
      codes.PROXY_UNREACHABLE,
      `could not open a socket to ${label}: ${cause?.message ?? cause}`,
      detail,
    );
  }

  if (socket.opened) {
    const closeLate = () => {
      void quietClose(socket);
      void Promise.resolve(socket.opened).then(
        () => quietClose(socket),
        () => {},
      );
    };
    try {
      await raceAbort(signal, closeLate, async () => {
        try {
          await socket.opened;
        } catch (cause) {
          await quietClose(socket);
          if (wrapOpenError) {
            throw new ProxyError(
              codes.PROXY_UNREACHABLE,
              `connection to ${label} failed: ${cause?.message ?? cause}`,
              detail,
            );
          }
          throw cause;
        }
      });
    } catch (err) {
      await quietClose(socket);
      throw err;
    }
  }
  if (signal?.aborted) {
    await quietClose(socket);
    signal.throwIfAborted?.();
  }
  return socket;
}

/**
 * Wrap a proxy handshake's buffered reader plus its socket as a byte stream, promoting to
 * direct zero-copy BYOB reads once any handshake leftovers have been drained.
 * @param {{ readable: ReadableStream<Uint8Array> }} socket
 * @param {import('../util/bytes.js').ByteReader} reader
 * @returns {ReadableStream<Uint8Array>}
 */
export function tunnelReadable(socket, reader) {
  /** @type {ReadableStreamBYOBReader | null} */
  let direct = null;
  let buffered = reader;
  let promoted = false;

  const promote = () => {
    if (promoted || buffered.buffered > 0 || buffered.atEof) return;
    promoted = true;
    buffered.releaseLock();
    try {
      direct = /** @type {ReadableStreamBYOBReader} */ (
        socket.readable.getReader({ mode: 'byob' })
      );
    } catch {
      buffered = new ByteReader(socket.readable);
    }
  };

  return new ReadableStream({
    type: 'bytes',
    autoAllocateChunkSize: TUNNEL_CHUNK,
    async pull(controller) {
      const req = controller.byobRequest;
      const view = req.view;
      promote();
      if (direct) {
        const { byteOffset, byteLength } = view;
        const bufLen = view.buffer.byteLength;
        const { value, done } = await direct.read(
          new Uint8Array(view.buffer, byteOffset, byteLength),
        );
        if (done) {
          controller.close();
          req.respondWithNewView(value ?? new Uint8Array(new ArrayBuffer(bufLen), byteOffset, 0));
          return;
        }
        req.respondWithNewView(value);
        return;
      }
      const chunk = await buffered.readSome(view.byteLength);
      if (chunk === null) {
        controller.close();
        req.respond(0);
        return;
      }
      new Uint8Array(view.buffer, view.byteOffset, view.byteLength).set(chunk);
      req.respond(chunk.byteLength);
    },
    cancel(reason) {
      return direct ? direct.cancel(reason) : buffered.cancel(reason);
    },
  });
}

/**
 * Wrap a socket and its post-handshake reader into a ProxyTunnel duplex.
 * @param {import('./index.js').Duplex} socket
 * @param {import('../util/bytes.js').ByteReader} reader
 * @returns {import('./http-connect.js').ProxyTunnel}
 */
export function tunnelFrom(socket, reader) {
  return {
    readable: tunnelReadable(socket, reader),
    writable: socket.writable,
    opened: socket.opened,
    close: () => socket.close?.(),
    socket,
  };
}
