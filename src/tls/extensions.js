// TLS extension encoding and decoding.

import { TlsError, TlsUnsupportedError, codes, hex16 } from '../errors.js';
import { utf8, u16, u32 } from '../util/bytes.js';
import { Builder, Cursor, vector } from './wire.js';
import {
  EXTENSION,
  GROUP,
  GROUP_NAME,
  GROUP_PARAMS,
  SIG_SCHEME_NAME,
  SUPPORTED_GROUPS,
  SUPPORTED_SIG_SCHEMES,
  TLS12,
  TLS13,
  VERSION_NAME,
} from './constants.js';

const textDecoder = new TextDecoder();

/** Wrap a body as `extension_type || extension_data<0..2^16-1>`. */
function ext(type, body) {
  return new Builder().u16(type).vector(2, body).build();
}

/** Encode an extension whose body is a length-prefixed list of uint16 values. */
function encodeU16List(type, items, lenBytes) {
  const b = new Builder();
  for (const x of items) b.u16(x);
  return ext(type, vector(lenBytes, b.build()));
}

/**
 * Encode an extension of arbitrary type and body (used for GREASE).
 * @param {number} type
 * @param {Uint8Array} body
 * @returns {Uint8Array}
 */
export function encodeRawExtension(type, body) {
  return ext(type, body);
}

// ------------------------------------------------------------------ encoders (ClientHello)

/**
 * server_name (RFC 6066 s3). Returns null for IP literals (SNI is forbidden for IPs).
 * @param {string} hostname
 * @returns {Uint8Array | null}
 */
export function encodeServerName(hostname) {
  if (isIpLiteral(hostname)) return null;
  const name = utf8(hostname);
  // extension_data<0..65535> holds list_len(2) + name_type(1) + name_len(2) + name
  if (name.byteLength === 0 || name.byteLength > 0xffff - 5) {
    throw new TlsError(codes.CONFIG_INVALID, `server_name of ${name.byteLength} bytes is invalid`);
  }
  const entry = new Builder().u8(0).vector(2, name).build();
  return ext(EXTENSION.server_name, vector(2, entry));
}

/**
 * status_request (RFC 6066 s8): request a stapled OCSP response.
 * @returns {Uint8Array}
 */
export function encodeStatusRequest() {
  return ext(
    EXTENSION.status_request,
    new Builder().u8(1).vector(2, new Uint8Array(0)).vector(2, new Uint8Array(0)).build(),
  );
}

/**
 * @param {number[]} versions in preference order
 * @returns {Uint8Array}
 */
export function encodeSupportedVersions(versions) {
  return encodeU16List(EXTENSION.supported_versions, versions, 1);
}

/**
 * @param {number[]} [groups]
 * @returns {Uint8Array}
 */
export function encodeSupportedGroups(groups = SUPPORTED_GROUPS) {
  return encodeU16List(EXTENSION.supported_groups, groups, 2);
}

/**
 * @param {number[]} [schemes]
 * @returns {Uint8Array}
 */
export function encodeSignatureAlgorithms(schemes = SUPPORTED_SIG_SCHEMES) {
  return encodeU16List(EXTENSION.signature_algorithms, schemes, 2);
}

/**
 * key_share entries in ClientHello order (public halves only).
 * @param {Array<{ group: number, keyExchange: Uint8Array }>} shares
 * @returns {Uint8Array}
 */
export function encodeKeyShare(shares) {
  const b = new Builder();
  for (const { group, keyExchange } of shares) {
    b.u16(group).vector(2, keyExchange);
  }
  return ext(EXTENSION.key_share, vector(2, b.build()));
}

/**
 * HelloRetryRequest key_share carries a bare group id.
 * @param {number} group
 * @returns {Uint8Array}
 */
export function encodeKeyShareHrr(group) {
  return ext(EXTENSION.key_share, u16(group));
}

/**
 * @param {string[]} protocols
 * @returns {Uint8Array}
 */
export function encodeAlpn(protocols) {
  const b = new Builder();
  for (const p of protocols) {
    const name = utf8(p);
    if (name.byteLength === 0 || name.byteLength > 255) {
      throw new TlsError(
        codes.CONFIG_INVALID,
        `ALPN protocol name of ${name.byteLength} bytes is outside 1..255 (RFC 7301 s3.1)`,
      );
    }
    b.vector(1, name);
  }
  return ext(EXTENSION.alpn, vector(2, b.build()));
}

/** psk_key_exchange_modes (RFC 8446 s4.2.9): psk_dhe_ke(1) only for forward secrecy. */
export function encodePskKeyExchangeModes() {
  return ext(EXTENSION.psk_key_exchange_modes, vector(1, Uint8Array.from([1])));
}

/**
 * pre_shared_key for ClientHello (RFC 8446 s4.2.11) with a zeroed binder placeholder
 * patched by `setPskBinder` after truncating the hello.
 * @param {object} psk
 * @param {Uint8Array} psk.identity
 * @param {number} psk.obfuscatedTicketAge
 * @param {number} psk.binderLen
 * @returns {Uint8Array}
 */
export function encodePreSharedKey({ identity, obfuscatedTicketAge, binderLen }) {
  if (identity.byteLength === 0 || identity.byteLength > 0xffff) {
    throw new TlsError(
      codes.TLS_TICKET,
      `PSK identity of ${identity.byteLength} bytes is outside 1..65535 and cannot be offered`,
      { length: identity.byteLength },
    );
  }
  const entry = new Builder().vector(2, identity).push(u32(obfuscatedTicketAge >>> 0)).build();
  const binders = vector(2, vector(1, new Uint8Array(binderLen)));
  return ext(EXTENSION.pre_shared_key, new Builder().vector(2, entry).push(binders).build());
}

/**
 * Trailing ClientHello bytes occupied by the single-binder list (RFC 8446 s4.2.11.2).
 * @param {number} binderLen
 * @returns {number}
 */
export function pskBinderTrailerLength(binderLen) {
  return 2 + 1 + binderLen;
}

/**
 * ServerHello pre_shared_key: bare uint16 selected_identity (RFC 8446 s4.2.11).
 * @param {Uint8Array} data
 * @returns {number}
 */
export function decodeServerPreSharedKey(data) {
  const c = new Cursor(data, 'ServerHello pre_shared_key');
  const selected = c.u16('selected_identity');
  c.end('selected_identity');
  return selected;
}

/** RFC 7627 extended_master_secret. */
export function encodeExtendedMasterSecret() {
  return ext(EXTENSION.extended_master_secret, new Uint8Array(0));
}

/** RFC 5746 empty renegotiation_info. */
export function encodeRenegotiationInfo() {
  return ext(EXTENSION.renegotiation_info, vector(1, new Uint8Array(0)));
}

/** RFC 8422 s5.1.2: uncompressed points only. */
export function encodeEcPointFormats() {
  return ext(EXTENSION.ec_point_formats, vector(1, Uint8Array.from([0])));
}

/**
 * @param {Array<Uint8Array | null>} parts
 * @returns {Uint8Array}
 */
export function encodeExtensionBlock(parts) {
  const b = new Builder();
  for (const p of parts) if (p) b.push(p);
  return vector(2, b.build());
}

// ------------------------------------------------------------------ decoding

/**
 * Decode an extension block into a Map, rejecting duplicate extension types.
 * @param {Uint8Array} bytes
 * @param {string} where
 * @returns {Map<number, Uint8Array>}
 */
export function decodeExtensionBlock(bytes, where) {
  const c = new Cursor(bytes, `${where} extensions`);
  const out = new Map();
  while (!c.done) {
    const type = c.u16('extension_type');
    const data = c.vector(2, 'extension_data');
    if (out.has(type)) {
      throw new TlsError(
        codes.TLS_HANDSHAKE,
        `${where} contains extension ${hex16(type)} twice`,
        { where, extension: type },
      );
    }
    out.set(type, data);
  }
  return out;
}

/**
 * RFC 8446 s4.2 / RFC 5246 s7.4.1.4: reject any extension not offered in ClientHello.
 * @param {Map<number, Uint8Array>} received
 * @param {Set<number>} offered
 * @param {string} where
 * @returns {void}
 */
export function rejectUnofferedExtensions(received, offered, where) {
  for (const type of received.keys()) {
    if (!offered.has(type)) {
      throw new TlsError(
        codes.TLS_EXTENSION_UNSUPPORTED,
        `${where} contains extension ${hex16(type)} which was not offered in ClientHello`,
        { where, extension: type },
      );
    }
  }
}

/**
 * @param {Uint8Array} data
 * @returns {number}
 */
export function decodeSelectedVersion(data) {
  const c = new Cursor(data, 'supported_versions');
  const v = c.u16('selected_version');
  c.end('selected_version');
  return v;
}

/**
 * @param {Uint8Array} data
 * @param {string} where
 * @returns {{ group: number, keyExchange: Uint8Array }}
 */
export function decodeKeyShareEntry(data, where) {
  const c = new Cursor(data, `${where} key_share`);
  const group = c.u16('group');
  const keyExchange = c.vector(2, 'key_exchange');
  c.end('key_share entry');
  return { group, keyExchange };
}

/**
 * HelloRetryRequest key_share is a bare group id.
 * @param {Uint8Array} data
 * @returns {number}
 */
export function decodeKeyShareHrr(data) {
  const c = new Cursor(data, 'HelloRetryRequest key_share');
  const group = c.u16('selected_group');
  c.end('selected_group');
  return group;
}

/**
 * @param {Uint8Array} data
 * @returns {string} the single protocol selected by the server (RFC 7301 s3.2)
 */
export function decodeAlpn(data) {
  const c = new Cursor(data, 'alpn');
  const list = c.sub(2, 'protocol_name_list');
  const name = list.vector(1, 'protocol_name');
  if (name.byteLength === 0) {
    throw new TlsError(codes.TLS_ALPN, 'ALPN protocol_name must not be empty (RFC 7301 s3.1)');
  }
  list.end('protocol_name_list');
  c.end('alpn');
  return textDecoder.decode(name);
}

// ------------------------------------------------------------------ validation helpers

/**
 * @param {number} group
 * @param {string} where
 * @returns {import('./constants.js').GroupParams}
 */
export function requireSupportedGroup(group, where) {
  const params = GROUP_PARAMS[group];
  if (!params) {
    const name = GROUP_NAME[group] ?? 'unknown';
    throw new TlsUnsupportedError(
      codes.TLS_GROUP_UNSUPPORTED,
      `server selected group ${hex16(group)} (${name}) in ${where}, not implemented; ` +
        `offered ${SUPPORTED_GROUPS.map((g) => `${GROUP_NAME[g]}(${hex16(g)})`).join(', ')}`,
      { group, groupName: name },
    );
  }
  return params;
}

/**
 * @param {number} scheme
 * @returns {string}
 */
export function describeSigScheme(scheme) {
  return `${hex16(scheme)}${SIG_SCHEME_NAME[scheme] ? ` (${SIG_SCHEME_NAME[scheme]})` : ''}`;
}

/**
 * @param {number} version
 * @returns {string}
 */
export function describeVersion(version) {
  return `${hex16(version)}${VERSION_NAME[version] ? ` (${VERSION_NAME[version]})` : ''}`;
}

/**
 * Classify whether a host string is an IP literal (disallowed in SNI).
 * @param {string} host
 * @returns {boolean}
 */
export function isIpLiteral(host) {
  if (host.includes(':')) return true;
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}

export { GROUP, TLS12, TLS13 };
