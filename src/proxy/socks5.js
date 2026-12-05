// SOCKS5 (RFC 1928) with username/password authentication (RFC 1929).

import { ConfigError, ProxyError, codes, hex8 } from '../errors.js';
import { ByteReader, ByteWriter, concat, quietClose, utf8 } from '../util/bytes.js';
import { dialSocket, raceAbort, tunnelFrom, validateTarget } from './tunnel.js';

const VERSION = 0x05;
const AUTH_VERSION = 0x01;
const METHOD_NONE = 0x00;
const METHOD_USERPASS = 0x02;
const METHOD_UNACCEPTABLE = 0xff;
const CMD_CONNECT = 0x01;

const ATYP = { ipv4: 0x01, domain: 0x03, ipv6: 0x04 };

const REPLY = {
  0x00: 'succeeded',
  0x01: 'general SOCKS server failure',
  0x02: 'connection not allowed by ruleset',
  0x03: 'network unreachable',
  0x04: 'host unreachable',
  0x05: 'connection refused',
  0x06: 'TTL expired',
  0x07: 'command not supported',
  0x08: 'address type not supported',
};

const IPV4_RE = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/;
const isIpv4 = (h) => IPV4_RE.test(h) && h.split('.').every((o) => Number(o) <= 255);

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
export async function openSocks5({ proxy, target, connect, signal }) {
  validateTarget(target);
  const where = `${proxy.hostname}:${proxy.port}`;

  const socket = await dialSocket({
    hostname: proxy.hostname,
    port: proxy.port,
    connect,
    secureTransport: 'off',
    signal,
    label: `SOCKS5 proxy ${where}`,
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
        reader = new ByteReader(socket.readable);
        writer = new ByteWriter(socket.writable);

        const method = await greet(reader, writer, proxy, where);
        if (method === METHOD_USERPASS) await authenticate(reader, writer, proxy, where);

        await request(reader, writer, target, where);
        writer.releaseLock();
        writer = null;
        return tunnelFrom(socket, reader);
      },
    );
  } catch (err) {
    await cleanup(err);
    throw err;
  }
}

/** @private */
async function greet(reader, writer, proxy, where) {
  const methods = proxy.username ? [METHOD_NONE, METHOD_USERPASS] : [METHOD_NONE];
  await writer.write(Uint8Array.from([VERSION, methods.length, ...methods]));

  const reply = await readExactly(reader, 2, 'SOCKS5 method selection', where);
  if (reply[0] !== VERSION) {
    throw new ProxyError(
      codes.PROXY_PROTOCOL,
      `SOCKS5 proxy ${where} answered the greeting with version ${hex8(reply[0])}, expected 0x05`,
      { proxy: where, version: reply[0] },
    );
  }
  const method = reply[1];
  if (method === METHOD_UNACCEPTABLE) {
    throw new ProxyError(
      codes.SOCKS5_NO_ACCEPTABLE_AUTH,
      `SOCKS5 proxy ${where} accepted none of the methods offered ` +
        `(${methods.map(hex8).join(', ')}); ` +
        (proxy.username
          ? 'it wants an authentication method this package does not implement (only ' +
            'username/password, RFC 1929, is supported)'
          : 'it requires authentication but no credentials were configured'),
      { proxy: where, offered: methods },
    );
  }
  if (!methods.includes(method)) {
    throw new ProxyError(
      codes.SOCKS5_NO_ACCEPTABLE_AUTH,
      `SOCKS5 proxy ${where} selected authentication method ${hex8(method)}, which was not ` +
        `offered (offered: ${methods.map(hex8).join(', ')})`,
      { proxy: where, method, offered: methods },
    );
  }
  return method;
}

/** @private */
async function authenticate(reader, writer, proxy, where) {
  const user = utf8(proxy.username);
  const pass = utf8(proxy.password ?? '');
  if (user.byteLength > 255 || pass.byteLength > 255) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      `SOCKS5 username (${user.byteLength} bytes) and password (${pass.byteLength} bytes) ` +
        'must each be at most 255 bytes',
    );
  }
  await writer.write(
    concat([
      Uint8Array.from([AUTH_VERSION, user.byteLength]),
      user,
      Uint8Array.from([pass.byteLength]),
      pass,
    ]),
  );

  const reply = await readExactly(reader, 2, 'SOCKS5 authentication reply', where);
  if (reply[0] !== AUTH_VERSION) {
    throw new ProxyError(
      codes.PROXY_PROTOCOL,
      `SOCKS5 proxy ${where} answered authentication with version ${hex8(reply[0])}, expected 0x01`,
      { proxy: where, version: reply[0] },
    );
  }
  if (reply[1] !== 0x00) {
    throw new ProxyError(
      codes.PROXY_AUTH_FAILED,
      `SOCKS5 proxy ${where} rejected the credentials for user "${proxy.username}" ` +
        `(status ${hex8(reply[1])})`,
      { proxy: where, status: reply[1] },
    );
  }
}

/** @private */
async function request(reader, writer, target, where) {
  await writer.write(
    concat([Uint8Array.from([VERSION, CMD_CONNECT, 0x00]), encodeAddress(target)]),
  );

  const head = await readExactly(reader, 4, 'SOCKS5 reply', where);
  if (head[0] !== VERSION) {
    throw new ProxyError(
      codes.PROXY_PROTOCOL,
      `SOCKS5 proxy ${where} answered CONNECT with version ${hex8(head[0])}, expected 0x05`,
      { proxy: where, version: head[0] },
    );
  }
  const rep = head[1];
  if (rep !== 0x00) {
    throw new ProxyError(
      codes.SOCKS5_REPLY,
      `SOCKS5 proxy ${where} refused CONNECT to ${target.hostname}:${target.port}: ` +
        `${REPLY[rep] ?? 'unassigned reply code'} (${hex8(rep)})`,
      { proxy: where, reply: rep, target: `${target.hostname}:${target.port}` },
    );
  }
  const addrLen = await boundAddressLength(reader, head[3], where);
  await readExactly(reader, addrLen + 2, 'SOCKS5 BND.ADDR and BND.PORT', where);
}

/** @private */
async function boundAddressLength(reader, atyp, where) {
  if (atyp === ATYP.ipv4) return 4;
  if (atyp === ATYP.ipv6) return 16;
  if (atyp === ATYP.domain) {
    const len = await readExactly(reader, 1, 'SOCKS5 BND.ADDR length', where);
    return len[0];
  }
  throw new ProxyError(
    codes.SOCKS5_ADDR_TYPE,
    `SOCKS5 proxy ${where} replied with address type ${hex8(atyp)}; the reply cannot be framed ` +
      'and the stream position is unknown, so the tunnel is unusable',
    { proxy: where, atyp },
  );
}

/**
 * Encode DST.ADDR + DST.PORT, preferring ATYP 0x03 (domain) for non-IP hostnames.
 * @param {{ hostname: string, port: number }} target
 * @returns {Uint8Array}
 */
export function encodeAddress(target) {
  const { hostname, port } = target;
  const portBytes = Uint8Array.from([(port >> 8) & 0xff, port & 0xff]);

  if (isIpv4(hostname)) {
    const octets = hostname.split('.').map(Number);
    return concat([Uint8Array.from([ATYP.ipv4, ...octets]), portBytes]);
  }
  if (hostname.includes(':')) {
    return concat([Uint8Array.from([ATYP.ipv6]), parseIpv6(hostname), portBytes]);
  }
  const name = utf8(hostname);
  if (name.byteLength === 0 || name.byteLength > 255) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      `SOCKS5 domain name must be 1..255 bytes, got ${name.byteLength}`,
      { hostname },
    );
  }
  return concat([Uint8Array.from([ATYP.domain, name.byteLength]), name, portBytes]);
}

/**
 * Parse an IPv6 literal (with optional brackets, zone id, `::` compression, or embedded IPv4)
 * into 16 network-order bytes.
 * @param {string} text
 * @returns {Uint8Array}
 */
export function parseIpv6(text) {
  let s = text.replace(/^\[|\]$/g, '');
  const zone = s.indexOf('%');
  if (zone !== -1) s = s.slice(0, zone);

  let tail = [];
  let targetGroups = 8;
  const lastColon = s.lastIndexOf(':');
  const maybeV4 = lastColon === -1 ? s : s.slice(lastColon + 1);
  if (maybeV4.includes('.')) {
    if (lastColon === -1 || !isIpv4(maybeV4)) {
      throw new ConfigError(codes.CONFIG_INVALID, `"${text}" is not a valid IPv6 address`);
    }
    const o = maybeV4.split('.').map(Number);
    tail = [(o[0] << 8) | o[1], (o[2] << 8) | o[3]];
    targetGroups = 6;
    s = s[lastColon - 1] === ':' ? s.slice(0, lastColon + 1) : s.slice(0, lastColon);
  }

  const halves = s.split('::');
  if (halves.length > 2) {
    throw new ConfigError(codes.CONFIG_INVALID, `"${text}" has more than one "::"`);
  }
  const parse = (part) =>
    part === ''
      ? []
      : part.split(':').map((g) => {
          if (!/^[0-9a-fA-F]{1,4}$/.test(g)) {
            throw new ConfigError(codes.CONFIG_INVALID, `"${text}" has an invalid group "${g}"`);
          }
          return parseInt(g, 16);
        });

  let groups;
  if (halves.length === 2) {
    const head = parse(halves[0]);
    const rest = parse(halves[1]);
    const fill = targetGroups - head.length - rest.length;
    if (fill < 1) throw new ConfigError(codes.CONFIG_INVALID, `"${text}" has too many groups`);
    groups = [...head, ...new Array(fill).fill(0), ...rest, ...tail];
  } else {
    groups = [...parse(halves[0]), ...tail];
  }
  if (groups.length !== 8) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      `"${text}" expands to ${groups.length} groups, not 8`,
    );
  }
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    out[i * 2] = (groups[i] >> 8) & 0xff;
    out[i * 2 + 1] = groups[i] & 0xff;
  }
  return out;
}

/** @private */
async function readExactly(reader, n, what, where) {
  try {
    return await reader.readExactly(n, what);
  } catch (cause) {
    throw new ProxyError(
      codes.PROXY_PROTOCOL,
      `SOCKS5 proxy ${where} closed or stalled during ${what}: ${cause?.message ?? cause}`,
      { proxy: where, what },
    );
  }
}
