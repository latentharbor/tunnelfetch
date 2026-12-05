// HTTP CONNECT tunnelling (RFC 9110 §9.3.6; wire syntax RFC 9112).

import { ConfigError, LimitError, ProxyError, codes } from '../errors.js';
import { ByteReader, ByteWriter, latin1, quietClose, utf8 } from '../util/bytes.js';
import { FIELD_VALUE_RE } from '../http1/grammar.js';
import { dialSocket, raceAbort, tunnelFrom, validateTarget } from './tunnel.js';

const CRLFCRLF = utf8('\r\n\r\n');
const MAX_REPLY_HEADER = 32 * 1024;

/** @typedef {import('./index.js').Duplex & { socket: import('./index.js').Duplex }} ProxyTunnel */

/**
 * @typedef {object} HttpConnectOptions
 * @property {import('./index.js').ProxyConfig} proxy protocol 'http' or 'https'
 * @property {{ hostname: string, port: number }} target
 * @property {import('./index.js').ConnectFn} connect injected socket factory
 * @property {AbortSignal} [signal]
 * @property {{ maxProxyReplyBytes?: number }} [limits] CONNECT reply head cap, default 32768
 */

/** @private */
function basicCredentials(username, password) {
  if (username.includes(':')) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      'HTTP Basic proxy username must not contain ":" (RFC 7617)',
    );
  }
  return btoa(latin1(utf8(`${username}:${password ?? ''}`)));
}

/** @private */
function authority(hostname, port) {
  return hostname.includes(':') ? `[${hostname}]:${port}` : `${hostname}:${port}`;
}

/**
 * Establish a CONNECT tunnel through an http/https proxy.
 * @param {HttpConnectOptions} args
 * @returns {Promise<ProxyTunnel>}
 */
export async function openHttpConnect({ proxy, target, connect, signal, limits = {} }) {
  validateTarget(target);
  const requestText = buildConnectRequest(proxy, target);
  const overTls = proxy.protocol === 'https';
  const where = `${proxy.hostname}:${proxy.port}`;

  const socket = await dialSocket({
    hostname: proxy.hostname,
    port: proxy.port,
    connect,
    secureTransport: overTls ? 'on' : 'off',
    signal,
    label: `proxy ${where}`,
    detail: { proxy: where },
  });

  let reader;
  let writer;
  const cleanup = async (err) => {
    try {
      writer?.releaseLock();
      await reader?.cancel(err);
    } catch {
      /* ignore */
    }
    await quietClose(socket);
  };

  try {
    return await raceAbort(
      signal,
      (reason) => {
        void cleanup(reason);
      },
      async () => {
        writer = new ByteWriter(socket.writable);
        await writer.write(utf8(requestText));
        writer.releaseLock();
        writer = null;

        reader = new ByteReader(socket.readable);
        const max = limits.maxProxyReplyBytes ?? MAX_REPLY_HEADER;
        let block;
        try {
          block = await reader.readUntil(CRLFCRLF, max, 'proxy CONNECT reply');
        } catch (cause) {
          if (cause instanceof LimitError) throw cause;
          throw new ProxyError(
            codes.PROXY_PROTOCOL,
            `proxy ${where} closed or misbehaved before completing its CONNECT reply: ${cause?.message ?? cause}`,
            { proxy: where },
          );
        }
        const reply = parseReply(latin1(block), where);
        if (reply.status < 200 || reply.status > 299) {
          throw replyError(reply, proxy, target, where);
        }
        return tunnelFrom(socket, reader);
      },
    );
  } catch (err) {
    await cleanup(err);
    throw err;
  }
}

/** @private */
function buildConnectRequest(proxy, target) {
  const host = authority(target.hostname, target.port);
  const lines = [`CONNECT ${host} HTTP/1.1`, `Host: ${host}`];
  if (proxy.username) {
    lines.push(`Proxy-Authorization: Basic ${basicCredentials(proxy.username, proxy.password)}`);
  }
  const pc = proxy.proxyConnection === undefined ? 'keep-alive' : proxy.proxyConnection;
  if (pc !== null) {
    if (typeof pc !== 'string' || !FIELD_VALUE_RE.test(pc)) {
      throw new ConfigError(
        codes.CONFIG_INVALID,
        'proxyConnection must be a valid HTTP field value with no control bytes',
      );
    }
    lines.push(`Proxy-Connection: ${pc}`);
  }
  return `${lines.join('\r\n')}\r\n\r\n`;
}

/** @private */
function parseReply(text, where) {
  const [statusLine, ...headerLines] = text.split('\r\n');
  const m = /^HTTP\/(\d)\.(\d) (\d{3})(?: (.*))?$/.exec(statusLine ?? '');
  if (!m) {
    throw new ProxyError(
      codes.PROXY_PROTOCOL,
      `proxy ${where} did not answer CONNECT with an HTTP status line (got ${JSON.stringify(
        (statusLine ?? '').slice(0, 80),
      )})`,
      { proxy: where, statusLine },
    );
  }
  const headers = new Map();
  for (const line of headerLines) {
    if (line === '') break;
    const i = line.indexOf(':');
    if (i <= 0) continue;
    headers.set(line.slice(0, i).toLowerCase().trim(), line.slice(i + 1).trim());
  }
  return {
    httpVersion: `${m[1]}.${m[2]}`,
    status: Number(m[3]),
    reason: m[4] ?? '',
    headers,
    statusLine,
  };
}

/** @private */
function replyError(reply, proxy, target, where) {
  const to = authority(target.hostname, target.port);
  if (reply.status === 407) {
    const challenge = reply.headers.get('proxy-authenticate') ?? '(none sent)';
    return proxy.username
      ? new ProxyError(
          codes.PROXY_AUTH_FAILED,
          `proxy ${where} rejected the supplied credentials for user "${proxy.username}" ` +
            `(407 ${reply.reason}); it offers: ${challenge}`,
          { proxy: where, challenge, status: 407 },
        )
      : new ProxyError(
          codes.PROXY_AUTH_REQUIRED,
          `proxy ${where} requires authentication (407 ${reply.reason}); it offers: ${challenge}`,
          { proxy: where, challenge, status: 407 },
        );
  }
  return new ProxyError(
    codes.PROXY_CONNECT_REFUSED,
    `proxy ${where} refused CONNECT to ${to}: ${reply.status} ${reply.reason}`.trimEnd(),
    { proxy: where, target: to, status: reply.status, reason: reply.reason },
  );
}
