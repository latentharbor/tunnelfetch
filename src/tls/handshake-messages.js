// Handshake message encoding, decoding, negotiation checks, and shared driver helpers.

import { TlsError, TlsUnsupportedError, CertificateError, codes, hex8, hex16 } from '../errors.js';
import { concat, equal, timingSafeEqual, utf8 } from '../util/bytes.js';
import { Builder, Cursor, vector, handshakeMessage } from './wire.js';
import { greaseSource, greaseKeyShare, shuffleExtensions, isGrease } from './grease.js';
import { ecdsaDerToRaw } from '../trust/der.js';
import {
  HYBRID_GROUP,
  deriveClassicalSecret,
  deriveHybridSecret,
  generateClassicalKeyShare,
  generateHybridKeyShare,
} from './hybrid.js';
import { finishedVerifyData } from './keyschedule.js';
import {
  CIPHER_NAME,
  CIPHER_PARAMS,
  DOWNGRADE_SENTINEL_11,
  DOWNGRADE_SENTINEL_12,
  EXTENSION,
  GROUP_PARAMS,
  HANDSHAKE_TYPE,
  HANDSHAKE_TYPE_NAME,
  HELLO_RETRY_REQUEST_RANDOM,
  LEGACY_VERSION,
  SIG_SCHEME_PARAMS,
  TLS12,
  TLS12_CIPHERS,
  TLS13,
  TLS13_CIPHERS,
  SUPPORTED_GROUPS,
  SUPPORTED_SIG_SCHEMES,
  ALPN_HTTP11,
} from './constants.js';
import {
  decodeAlpn,
  decodeExtensionBlock,
  decodeKeyShareEntry,
  decodeKeyShareHrr,
  decodeSelectedVersion,
  describeSigScheme,
  describeVersion,
  encodeAlpn,
  encodeEcPointFormats,
  encodeExtendedMasterSecret,
  encodeExtensionBlock,
  encodeKeyShare,
  encodePreSharedKey,
  encodePskKeyExchangeModes,
  encodeRenegotiationInfo,
  encodeRawExtension,
  encodeServerName,
  encodeSignatureAlgorithms,
  encodeStatusRequest,
  encodeSupportedGroups,
  encodeSupportedVersions,
  pskBinderTrailerLength,
  rejectUnofferedExtensions,
  requireSupportedGroup,
} from './extensions.js';

const defaultRandom = (n) => crypto.getRandomValues(new Uint8Array(n));
const typeOfExt = (e) => (e[0] << 8) | e[1];

// ------------------------------------------------------------------ shared driver helpers

/**
 * Format a handshake message type for error diagnostics.
 * @private
 * @param {number} t
 * @returns {string}
 */
export const describeHandshakeType = (t) => `${hex8(t)} (${HANDSHAKE_TYPE_NAME[t] ?? 'unknown'})`;

/**
 * Demand a specific handshake message, turning close, unexpected CCS, HelloRequest, or wrong type
 * into typed errors.
 * @private
 * @param {import('./record.js').HandshakeMessage | { ccs: true } | null} msg
 * @param {number} type
 * @param {string} where
 * @param {{ onHelloRequest?: (() => never) | null }} [opts]
 * @returns {import('./record.js').HandshakeMessage}
 */
export function expectHandshakeMessage(msg, type, where, { onHelloRequest = null } = {}) {
  if (msg === null) {
    throw new TlsError(
      codes.TLS_TRUNCATED,
      `server closed the connection during the handshake while ${where} was expected`,
      { expected: HANDSHAKE_TYPE_NAME[type] ?? type },
    );
  }
  if ('ccs' in msg && msg.ccs) {
    throw new TlsError(codes.TLS_RECORD, `change_cipher_spec arrived where ${where} was expected`, {
      expected: HANDSHAKE_TYPE_NAME[type] ?? type,
    });
  }
  if (onHelloRequest && msg.type === 0) onHelloRequest();
  if (msg.type !== type) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `server sent handshake type ${describeHandshakeType(msg.type)} where ${where} was expected`,
      { got: msg.type, expected: type },
    );
  }
  return msg;
}

/**
 * Invoke `verifyPeer` and extract the validated leaf SPKI DER.
 * @private
 * @param {import('./handshake.js').VerifyPeer} verifyPeer
 * @param {Uint8Array[]} chain
 * @param {string} hostname
 * @param {Uint8Array | null} ocspResponse
 * @returns {Promise<{ peer: { spki: { spkiDer: Uint8Array } }, spki: Uint8Array }>}
 */
export async function verifyPeerSpki(verifyPeer, chain, hostname, ocspResponse) {
  const peer = await verifyPeer(chain, hostname, { ocspResponse });
  const spki = peer?.spki?.spkiDer;
  if (!spki) {
    throw new TlsError(
      codes.CONFIG_INVALID,
      'verifyPeer must resolve with the validated leaf certificate, including spki.spkiDer',
    );
  }
  return { peer, spki };
}

/**
 * Wrap a completed RecordLayer in a lazy-duplex TlsSession object.
 * @private
 * @param {import('./record.js').RecordLayer} record
 * @param {object} peer
 * @param {import('./connect.js').TlsSessionInfo} info
 * @returns {import('./connect.js').TlsSession}
 */
export function createTlsSession(record, peer, info) {
  /** @type {import('./connect.js').ByteDuplex | null} */
  let duplex = null;
  const lazyDuplex = () => (duplex ??= record.plaintextDuplex());
  return {
    get readable() {
      return lazyDuplex().readable;
    },
    get writable() {
      return lazyDuplex().writable;
    },
    record,
    peer,
    info,
    close: () => record.close(),
  };
}

/**
 * Build a ClientHello and compute/patch its PSK binder when `pskOffer` is present.
 * @private
 * @param {Omit<ClientHelloOptions, 'psk'>} helloOpts
 * @param {import('./handshake.js').OfferedPsk | null} pskOffer
 * @param {import('./transcript.js').Transcript | null} [transcript]
 * @returns {Promise<ClientHello>}
 */
export async function buildClientHelloWithPsk(helloOpts, pskOffer, transcript = null) {
  const hello = buildClientHello({
    ...helloOpts,
    psk: pskOffer && {
      identity: pskOffer.identity,
      obfuscatedTicketAge: pskOffer.obfuscatedTicketAge(),
      binderLen: pskOffer.binderLen,
    },
  });
  if (pskOffer) {
    const prefix = hello.message.subarray(0, hello.truncatedLength);
    const truncatedHash = transcript
      ? await transcript.hashWith(prefix)
      : new Uint8Array(await crypto.subtle.digest(pskOffer.hash, prefix));
    setPskBinder(
      hello,
      await finishedVerifyData(pskOffer.hash, pskOffer.binderKey, truncatedHash),
    );
  }
  return hello;
}

// ------------------------------------------------------------------ key shares

/**
 * Ephemeral key share: public wire bytes + private key.
 * @typedef {object} KeyShare
 * @property {number} group
 * @property {Uint8Array} keyExchange
 * @property {CryptoKey | import('./hybrid.js').HybridPrivate} privateKey
 */

/**
 * Generate an ephemeral key share for one group (classical WebCrypto or injected hybrid).
 * @param {number} group
 * @param {import('./connect.js').TlsDeps} [deps]
 * @returns {Promise<KeyShare>}
 */
export async function generateKeyShare(group, deps = {}) {
  if (group === HYBRID_GROUP) {
    return generateHybridKeyShare(deps.kem?.x25519mlkem768, deps);
  }
  return generateClassicalKeyShare(group, deps);
}

/**
 * Derive an ECDH/X25519 or X25519MLKEM768 shared secret.
 * @param {number} group
 * @param {CryptoKey | import('./hybrid.js').HybridPrivate} privateKey
 * @param {Uint8Array} peerKey
 * @param {import('./connect.js').TlsDeps} [deps]
 * @returns {Promise<Uint8Array>}
 */
export async function deriveSharedSecret(group, privateKey, peerKey, deps = {}) {
  if (group === HYBRID_GROUP) {
    return deriveHybridSecret(
      deps.kem?.x25519mlkem768,
      /** @type {import('./hybrid.js').HybridPrivate} */ (privateKey),
      peerKey,
    );
  }
  return deriveClassicalSecret(group, /** @type {CryptoKey} */ (privateKey), peerKey);
}

// ------------------------------------------------------------------ ClientHello

/**
 * @typedef {object} ClientHelloOptions
 * @property {string} hostname SNI, omitted for IP literals
 * @property {Array<{ group: number, keyExchange: Uint8Array }>} keyShares
 * @property {Uint8Array} [random]
 * @property {Uint8Array} [legacySessionId]
 * @property {number[]} [ciphers]
 * @property {number[]} [groups]
 * @property {number[]} [sigSchemes]
 * @property {string[]} [alpn]
 * @property {number[]} [versions]
 * @property {readonly number[] | 'shuffle'} [extensionOrder]
 * @property {Uint8Array[]} [extraExtensions]
 * @property {number[]} [omitExtensions]
 * @property {boolean | number} [grease]
 * @property {{ identity: Uint8Array, obfuscatedTicketAge: number, binderLen: number } | null} [psk]
 * @property {(n: number) => Uint8Array} [randomBytes]
 */

/**
 * Built ClientHello plus offer metadata needed to police the server's response and reproduce
 * GREASE/order across a HelloRetryRequest.
 * @typedef {object} ClientHello
 * @property {Uint8Array} message
 * @property {Uint8Array} clientRandom
 * @property {Uint8Array} legacySessionId
 * @property {number[]} offeredCiphers
 * @property {number[]} offeredGroups
 * @property {number[]} offeredSigSchemes
 * @property {Set<number>} offeredExtensions
 * @property {string[]} offeredAlpn
 * @property {number | false} greaseSeed
 * @property {number[]} emittedExtensionOrder
 * @property {number} [binderOffset]
 * @property {number} [truncatedLength]
 */

/** `extensionOrder: SHUFFLE_EXTENSIONS` shuffles middle extensions like Chromium. */
export const SHUFFLE_EXTENSIONS = 'shuffle';

/** curl 8.21.0 / OpenSSL 3.6.3 captured extension order. */
export const CURL_EXTENSION_ORDER = Object.freeze([
  EXTENSION.renegotiation_info,
  EXTENSION.server_name,
  EXTENSION.status_request,
  EXTENSION.ec_point_formats,
  EXTENSION.supported_groups,
  EXTENSION.alpn,
  EXTENSION.extended_master_secret,
  EXTENSION.signature_algorithms,
  EXTENSION.supported_versions,
  EXTENSION.psk_key_exchange_modes,
  EXTENSION.key_share,
]);

/**
 * @param {Array<Uint8Array | null>} parts
 * @param {readonly number[]} order
 * @returns {Array<Uint8Array>}
 */
function orderExtensions(parts, order) {
  const present = parts.filter(Boolean);
  const psk = present.filter((e) => typeOfExt(e) === EXTENSION.pre_shared_key);
  const rest = present.filter((e) => typeOfExt(e) !== EXTENSION.pre_shared_key);
  const rank = new Map(order.map((t, i) => [t, i]));
  return [
    ...rest
      .map((e, i) => ({ e, i, r: rank.get(typeOfExt(e)) ?? Number.MAX_SAFE_INTEGER }))
      .sort((x, y) => x.r - y.r || x.i - y.i)
      .map((x) => x.e),
    ...psk,
  ];
}

/**
 * Build a ClientHello handshake message and offer metadata.
 * @param {ClientHelloOptions} opts
 * @returns {ClientHello}
 */
export function buildClientHello({
  hostname,
  keyShares,
  random,
  legacySessionId,
  ciphers,
  groups = SUPPORTED_GROUPS,
  sigSchemes = SUPPORTED_SIG_SCHEMES,
  alpn = [ALPN_HTTP11],
  versions = [TLS13, TLS12],
  extensionOrder = CURL_EXTENSION_ORDER,
  extraExtensions = [],
  omitExtensions = [],
  psk = null,
  grease = false,
  randomBytes = defaultRandom,
}) {
  const randSeed = () => {
    const b = randomBytes(4);
    return ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  };
  const greaseSeed =
    grease === false || grease == null
      ? false
      : typeof grease === 'number'
        ? grease
        : randSeed();
  const g = greaseSeed === false ? null : greaseSource(greaseSeed);

  const clientRandom = random ?? randomBytes(32);
  if (clientRandom.byteLength !== 32) {
    throw new TlsError(
      codes.CONFIG_INVALID,
      `ClientHello.random must be 32 bytes, got ${clientRandom.byteLength}`,
    );
  }
  const sessionId = legacySessionId ?? randomBytes(32);
  if (sessionId.byteLength > 32) {
    throw new TlsError(
      codes.CONFIG_INVALID,
      `ClientHello.legacy_session_id must be at most 32 bytes, got ${sessionId.byteLength}`,
    );
  }

  const offersTls13 = versions.includes(TLS13);
  const offersTls12 = versions.includes(TLS12);
  const suites = ciphers ?? [
    ...(offersTls13 ? TLS13_CIPHERS : []),
    ...(offersTls12 ? TLS12_CIPHERS : []),
  ];
  if (suites.length === 0) {
    throw new TlsError(codes.CONFIG_INVALID, 'ClientHello would offer no cipher suites');
  }
  if (psk && !offersTls13) {
    throw new TlsError(
      codes.CONFIG_INVALID,
      'a resumption PSK was supplied but TLS 1.3 is not among the offered versions',
    );
  }

  // Draw all GREASE values up front before shuffling so adding a cookie or dropping PSK across
  // an HRR retry cannot shift any GREASE value (RFC 8446 s4.1.2).
  const greaseCipher = g ? g.take() : null;
  const greaseGroup = g ? g.take() : null;
  const greaseVersion = g && offersTls13 ? g.take() : null;
  const greaseKey = g && offersTls13 ? g.take() : null;
  const greaseHead = g ? g.take() : null;
  const greaseTail = g ? g.take() : null;

  const suiteBytes = new Builder();
  if (greaseCipher !== null) suiteBytes.u16(greaseCipher);
  for (const s of suites) suiteBytes.u16(s);

  const omit = new Set(omitExtensions);
  const rawParts = [
    encodeServerName(hostname),
    encodeStatusRequest(),
    encodeSupportedGroups(greaseGroup !== null ? [greaseGroup, ...groups] : groups),
    encodeSignatureAlgorithms(sigSchemes),
    alpn.length ? encodeAlpn(alpn) : null,
    offersTls13
      ? encodeSupportedVersions(greaseVersion !== null ? [greaseVersion, ...versions] : versions)
      : null,
    offersTls13
      ? encodeKeyShare([
          ...(greaseKey !== null ? [greaseKeyShare(greaseKey)] : []),
          ...keyShares.map(({ group, keyExchange }) => ({ group, keyExchange })),
        ])
      : null,
    offersTls13 ? encodePskKeyExchangeModes() : null,
    offersTls12 ? encodeExtendedMasterSecret() : null,
    offersTls12 ? encodeEcPointFormats() : null,
    offersTls12 ? encodeRenegotiationInfo() : null,
    ...extraExtensions,
    psk ? encodePreSharedKey(psk) : null,
  ];

  // Honor omitExtensions for every extension ID.
  const extensionParts = rawParts.filter((part) => part && !omit.has(typeOfExt(part)));
  const offered = new Set();
  for (const part of extensionParts) offered.add(typeOfExt(part));

  const laidReal =
    extensionOrder === SHUFFLE_EXTENSIONS
      ? shuffleExtensions(
          extensionParts,
          g ?? greaseSource(randSeed()),
          typeOfExt,
          EXTENSION.pre_shared_key,
        )
      : orderExtensions(extensionParts, extensionOrder);
  const emittedExtensionOrder = laidReal.map(typeOfExt);

  let laid = laidReal;
  if (greaseHead !== null && greaseTail !== null) {
    const head = encodeRawExtension(greaseHead, new Uint8Array(0));
    const tail = encodeRawExtension(greaseTail, Uint8Array.of(0));
    const pskAt = laidReal.findIndex((e) => typeOfExt(e) === EXTENSION.pre_shared_key);
    laid =
      pskAt === -1
        ? [head, ...laidReal, tail]
        : [head, ...laidReal.slice(0, pskAt), tail, ...laidReal.slice(pskAt)];
  }

  const body = new Builder()
    .u16(LEGACY_VERSION)
    .push(clientRandom)
    .vector(1, sessionId)
    .vector(2, suiteBytes.build())
    .vector(1, Uint8Array.from([0]))
    .push(encodeExtensionBlock(laid))
    .build();

  const message = handshakeMessage(HANDSHAKE_TYPE.client_hello, body);
  /** @type {ClientHello} */
  const out = {
    message,
    clientRandom,
    legacySessionId: sessionId,
    offeredCiphers: suites,
    offeredGroups: groups,
    offeredSigSchemes: sigSchemes,
    offeredExtensions: offered,
    offeredAlpn: alpn,
    greaseSeed,
    emittedExtensionOrder,
  };
  if (psk && offered.has(EXTENSION.pre_shared_key)) {
    out.binderOffset = message.byteLength - psk.binderLen;
    out.truncatedLength = message.byteLength - pskBinderTrailerLength(psk.binderLen);
  }
  return out;
}

/**
 * Patch the computed PSK binder over the zero placeholder emitted by `buildClientHello`.
 * @param {ClientHello} hello
 * @param {Uint8Array} binder
 */
export function setPskBinder(hello, binder) {
  if (
    hello.binderOffset === undefined ||
    hello.binderOffset + binder.byteLength !== hello.message.byteLength
  ) {
    throw new TlsError(
      codes.CONFIG_INVALID,
      `cannot patch a ${binder.byteLength}-byte PSK binder: the hello reserved ` +
        `${
          hello.binderOffset === undefined
            ? 'no placeholder'
            : `${hello.message.byteLength - hello.binderOffset} bytes`
        }`,
    );
  }
  hello.message.set(binder, hello.binderOffset);
}

// ------------------------------------------------------------------ ServerHello

/**
 * @typedef {object} ServerHello
 * @property {number} legacyVersion
 * @property {Uint8Array} random
 * @property {Uint8Array} legacySessionIdEcho
 * @property {number} cipherSuite
 * @property {Map<number, Uint8Array>} extensions
 * @property {boolean} isHelloRetryRequest
 */

/**
 * @param {Uint8Array} body
 * @returns {ServerHello}
 */
export function parseServerHello(body) {
  const c = new Cursor(body, 'ServerHello');
  const legacyVersion = c.u16('legacy_version');
  const random = c.take(32, 'random');
  const legacySessionIdEcho = c.vector(1, 'legacy_session_id_echo');
  const cipherSuite = c.u16('cipher_suite');
  const compressionMethod = c.u8('legacy_compression_method');
  const extensions = c.done
    ? new Map()
    : decodeExtensionBlock(c.vector(2, 'extensions'), 'ServerHello');
  c.end('ServerHello');

  if (compressionMethod !== 0) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `server selected compression method ${compressionMethod}; TLS compression is not implemented and is unsafe (CRIME)`,
      { compressionMethod },
    );
  }
  return {
    legacyVersion,
    random,
    legacySessionIdEcho,
    cipherSuite,
    extensions,
    isHelloRetryRequest: equal(random, HELLO_RETRY_REQUEST_RANDOM),
  };
}

/**
 * Decide the negotiated version and enforce RFC 8446 s4.1.3 downgrade guards.
 * @param {ServerHello} serverHello
 * @param {{ offeredVersions: number[] }} offer
 * @returns {number}
 */
export function negotiateVersion(serverHello, { offeredVersions }) {
  const ext = serverHello.extensions.get(EXTENSION.supported_versions);
  let selected;
  if (ext) {
    selected = decodeSelectedVersion(ext);
    if (selected !== TLS13) {
      throw new TlsError(
        codes.TLS_VERSION_UNSUPPORTED,
        `server sent supported_versions selecting ${describeVersion(selected)}; ` +
          'that extension may only select TLS 1.3 in a ServerHello',
        { selected },
      );
    }
    if (serverHello.legacyVersion !== LEGACY_VERSION) {
      throw new TlsError(
        codes.TLS_HANDSHAKE,
        `server negotiated TLS 1.3 but set legacy_version to ${describeVersion(serverHello.legacyVersion)}, expected 0x0303`,
        { legacyVersion: serverHello.legacyVersion },
      );
    }
  } else {
    selected = serverHello.legacyVersion;
  }

  if (!offeredVersions.includes(selected)) {
    throw new TlsUnsupportedError(
      codes.TLS_VERSION_UNSUPPORTED,
      `server selected ${describeVersion(selected)}, which was not offered ` +
        `(offered ${offeredVersions.map(describeVersion).join(', ')}). ` +
        'TLS 1.0 and 1.1 are not implemented: their only cipher suites are RC4 and CBC ' +
        'MAC-then-encrypt, whose padding check cannot be made constant-time in JavaScript.',
      { selected, offeredVersions },
    );
  }

  if (selected === TLS12 && offeredVersions.includes(TLS13)) {
    const tail = serverHello.random.subarray(24, 32);
    if (timingSafeEqual(tail, DOWNGRADE_SENTINEL_12) || timingSafeEqual(tail, DOWNGRADE_SENTINEL_11)) {
      throw new TlsError(
        codes.TLS_VERSION_UNSUPPORTED,
        'server planted the RFC 8446 downgrade sentinel in ServerHello.random while negotiating ' +
          'TLS 1.2, which means a TLS 1.3 capable server saw a tampered ClientHello',
        { sentinel: true },
      );
    }
  }
  return selected;
}

/**
 * Validate the server's chosen cipher suite against the offer, version family, and GREASE rules.
 * @param {ServerHello} serverHello
 * @param {{ offeredCiphers: number[], version: number }} offer
 * @returns {{ suite: number, params: import('./constants.js').CipherParams }}
 */
export function negotiateCipher(serverHello, { offeredCiphers, version }) {
  const suite = serverHello.cipherSuite;
  if (isGrease(suite)) {
    throw new TlsUnsupportedError(
      codes.TLS_CIPHER_UNSUPPORTED,
      `server selected the GREASE cipher suite ${hex16(suite)}, which RFC 8701 reserves and ` +
        'requires a server to ignore.',
      { cipherSuite: suite },
    );
  }
  if (!offeredCiphers.includes(suite)) {
    throw new TlsUnsupportedError(
      codes.TLS_CIPHER_UNSUPPORTED,
      `server selected cipher suite ${hex16(suite)}` +
        `${CIPHER_NAME[suite] ? ` (${CIPHER_NAME[suite]})` : ''} under ${describeVersion(version)}, ` +
        'which was not offered. This package negotiates AEAD suites only: CBC suites are ' +
        'MAC-then-encrypt and cannot be implemented without a Lucky13 padding oracle in JavaScript.',
      { cipherSuite: suite, version },
    );
  }
  const params = CIPHER_PARAMS[suite];
  if (!params) {
    throw new TlsUnsupportedError(
      codes.TLS_CIPHER_UNSUPPORTED,
      `cipher suite ${hex16(suite)} was offered but this package cannot perform it, so the ` +
        "handshake cannot continue. Either the offer list has a bug, or `allowUnperformableCiphers` " +
        "was set to match a real client's cipher list and a server has selected one of those suites.",
      { cipherSuite: suite },
    );
  }
  const isTls13Suite = suite >= 0x1301 && suite <= 0x1305;
  if (version === TLS13 && !isTls13Suite) {
    throw new TlsError(
      codes.TLS_CIPHER_UNSUPPORTED,
      `server selected TLS 1.2 cipher suite ${hex16(suite)} under TLS 1.3`,
      { cipherSuite: suite },
    );
  }
  if (version === TLS12 && isTls13Suite) {
    throw new TlsError(
      codes.TLS_CIPHER_UNSUPPORTED,
      `server selected TLS 1.3 cipher suite ${hex16(suite)} under TLS 1.2`,
      { cipherSuite: suite },
    );
  }
  return { suite, params };
}

/**
 * RFC 8446 s4.1.3: verify legacy_session_id_echo matches ClientHello.legacy_session_id.
 * @param {ServerHello} serverHello
 * @param {Uint8Array} legacySessionId
 */
export function checkSessionIdEcho(serverHello, legacySessionId) {
  if (!equal(serverHello.legacySessionIdEcho, legacySessionId)) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      'server did not echo legacy_session_id; the ServerHello does not match our ClientHello',
    );
  }
}

/**
 * Validate echoed server_name has empty extension_data (RFC 6066 s3).
 * @private
 * @param {Map<number, Uint8Array>} extensions
 * @param {string} where
 */
export function checkServerNameEcho(extensions, where) {
  const sni = extensions.get(EXTENSION.server_name);
  if (sni && sni.byteLength !== 0) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `server_name in ${where} must have empty extension_data (RFC 6066 s3), got ${sni.byteLength} bytes`,
      { where, length: sni.byteLength },
    );
  }
}

/**
 * Extract the server's key_share and pair it with our matching private key.
 * @param {ServerHello} serverHello
 * @param {KeyShare[]} keyShares
 * @returns {{ group: number, keyExchange: Uint8Array, privateKey: KeyShare['privateKey'] }}
 */
export function selectServerKeyShare(serverHello, keyShares) {
  const ext = serverHello.extensions.get(EXTENSION.key_share);
  if (!ext) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      'TLS 1.3 ServerHello has no key_share extension; PSK-only resumption is not supported',
    );
  }
  const { group, keyExchange } = decodeKeyShareEntry(ext, 'ServerHello');
  const mine = keyShares.find((k) => k.group === group);
  if (!mine) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `server chose key_share group ${hex16(group)} for which no share was offered`,
      { group },
    );
  }
  return { group, keyExchange, privateKey: mine.privateKey };
}

/**
 * Parse HelloRetryRequest key_share and optional cookie.
 * @param {ServerHello} serverHello
 * @param {{ offeredGroups: number[] }} offer
 * @returns {{ group: number, cookie: Uint8Array | null }}
 */
export function parseHelloRetryRequest(serverHello, { offeredGroups }) {
  const ext = serverHello.extensions.get(EXTENSION.key_share);
  if (!ext) {
    throw new TlsError(codes.TLS_HANDSHAKE, 'HelloRetryRequest has no key_share extension');
  }
  const group = decodeKeyShareHrr(ext);
  if (!offeredGroups.includes(group)) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `HelloRetryRequest asked for group ${hex16(group)}, which was not in supported_groups`,
      { group },
    );
  }
  requireSupportedGroup(group, 'HelloRetryRequest');
  const cookie = serverHello.extensions.get(EXTENSION.cookie) ?? null;
  return { group, cookie };
}

// ------------------------------------------------------------------ NewSessionTicket

/**
 * Parse NewSessionTicket (RFC 8446 s4.6.1). Unrecognized extensions are ignored per s4.6.1.
 * @param {Uint8Array} body
 * @returns {{ lifetimeSec: number, ageAdd: number, nonce: Uint8Array, ticket: Uint8Array,
 *   maxEarlyDataSize: number | null }}
 */
export function parseNewSessionTicket(body) {
  const c = new Cursor(body, 'NewSessionTicket');
  const lifetimeSec = c.u32('ticket_lifetime');
  const ageAdd = c.u32('ticket_age_add');
  const nonce = c.vector(1, 'ticket_nonce');
  const ticket = c.vector(2, 'ticket');
  const exts = decodeExtensionBlock(c.vector(2, 'extensions'), 'NewSessionTicket');
  c.end('NewSessionTicket');
  if (ticket.byteLength === 0) {
    throw new TlsError(codes.TLS_TICKET, 'NewSessionTicket carries a zero-length ticket');
  }
  let maxEarlyDataSize = null;
  for (const [type, data] of exts) {
    if (type === EXTENSION.early_data) {
      if (data.byteLength !== 4) {
        throw new TlsError(
          codes.TLS_TICKET,
          `NewSessionTicket early_data extension is ${data.byteLength} bytes; max_early_data_size is a uint32 (RFC 8446 s4.2.10)`,
          { length: data.byteLength },
        );
      }
      maxEarlyDataSize = new Cursor(data, 'early_data').u32('max_early_data_size');
    }
  }
  return { lifetimeSec, ageAdd, nonce, ticket, maxEarlyDataSize };
}

// ------------------------------------------------------------------ Certificate & CertificateRequest

/**
 * Parse CertificateRequest (RFC 8446 s4.3.2).
 * @private
 * @param {Uint8Array} body
 * @returns {{ context: Uint8Array, extensions: Map<number, Uint8Array> }}
 */
export function parseCertificateRequest13(body) {
  const c = new Cursor(body, 'CertificateRequest');
  const context = c.vector(1, 'certificate_request_context');
  const extensions = decodeExtensionBlock(c.vector(2, 'extensions'), 'CertificateRequest');
  c.end('CertificateRequest');
  return { context, extensions };
}

/**
 * Parse CertificateStatus (RFC 6066 s8): status_type ocsp(1) || OCSPResponse<1..2^24-1>.
 * @param {Uint8Array} body
 * @param {string} where
 * @returns {Uint8Array}
 */
export function parseCertificateStatus(body, where) {
  const c = new Cursor(body, where);
  const statusType = c.u8('status_type');
  if (statusType !== 1) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `${where} carries status_type ${statusType}; only ocsp(1) is defined (RFC 6066 s8)`,
      { statusType },
    );
  }
  const response = c.vector(3, 'OCSPResponse');
  c.end(where);
  if (response.byteLength === 0) {
    throw new TlsError(codes.TLS_HANDSHAKE, `${where} carries a zero-length OCSPResponse`);
  }
  return response;
}

/**
 * Parse TLS 1.3 Certificate (RFC 8446 s4.4.2), policing per-entry extensions and extracting any
 * leaf OCSP staple.
 * @param {Uint8Array} body
 * @param {{ offeredExtensions?: Set<number> }} [opts]
 * @returns {{ chain: Uint8Array[], ocspResponse: Uint8Array | null }}
 */
export function parseCertificate13(body, { offeredExtensions = new Set() } = {}) {
  const c = new Cursor(body, 'Certificate');
  const context = c.vector(1, 'certificate_request_context');
  if (context.byteLength !== 0) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `server Certificate has a ${context.byteLength}-byte certificate_request_context; must be empty`,
    );
  }
  const list = c.sub(3, 'certificate_list');
  const chain = [];
  let ocspResponse = null;
  while (!list.done) {
    const der = list.vector(3, 'cert_data');
    if (der.byteLength === 0) {
      throw new TlsError(codes.TLS_HANDSHAKE, 'Certificate entry has zero-length cert_data');
    }
    const entryLabel = `CertificateEntry ${chain.length}`;
    const exts = decodeExtensionBlock(list.vector(2, 'certificate extensions'), entryLabel);
    rejectUnofferedExtensions(exts, offeredExtensions, entryLabel);
    for (const [type, data] of exts) {
      if (type === EXTENSION.status_request) {
        const staple = parseCertificateStatus(data, `${entryLabel} status_request`);
        if (chain.length === 0) ocspResponse = staple;
      } else if (type !== EXTENSION.signed_certificate_timestamp) {
        throw new TlsError(
          codes.TLS_HANDSHAKE,
          `${entryLabel} carries extension ${hex16(type)}, which does not belong in a Certificate message (RFC 8446 s4.2)`,
          { extension: type },
        );
      }
    }
    chain.push(der);
  }
  c.end('Certificate');
  if (chain.length === 0) {
    throw new CertificateError(codes.CERT_CHAIN_INCOMPLETE, 'server sent an empty certificate_list');
  }
  return { chain, ocspResponse };
}

/**
 * Parse TLS 1.2 Certificate (RFC 5246 s7.4.2).
 * @param {Uint8Array} body
 * @returns {Uint8Array[]}
 */
export function parseCertificate12(body) {
  const c = new Cursor(body, 'Certificate');
  const list = c.sub(3, 'certificate_list');
  const chain = [];
  while (!list.done) {
    const der = list.vector(3, 'certificate');
    if (der.byteLength === 0) {
      throw new TlsError(codes.TLS_HANDSHAKE, 'Certificate entry has zero length');
    }
    chain.push(der);
  }
  c.end('Certificate');
  if (chain.length === 0) {
    throw new CertificateError(codes.CERT_CHAIN_INCOMPLETE, 'server sent an empty certificate_list');
  }
  return chain;
}

/**
 * @param {Uint8Array} body
 * @returns {{ algorithm: number, signature: Uint8Array }}
 */
export function parseCertificateVerify(body) {
  const c = new Cursor(body, 'CertificateVerify');
  const algorithm = c.u16('signature algorithm');
  const signature = c.vector(2, 'signature');
  c.end('CertificateVerify');
  return { algorithm, signature };
}

/**
 * RFC 8446 s4.4.3 CertificateVerify signed content.
 * @param {Uint8Array} transcriptHash
 * @param {boolean} [isServer]
 * @returns {Uint8Array}
 */
export function certificateVerifyContent(transcriptHash, isServer = true) {
  const label = isServer ? 'TLS 1.3, server CertificateVerify' : 'TLS 1.3, client CertificateVerify';
  return concat([new Uint8Array(64).fill(0x20), utf8(label), Uint8Array.from([0]), transcriptHash]);
}

/**
 * Verify a handshake signature against the validated leaf's SPKI using WebCrypto.
 * @param {object} args
 * @param {number} args.scheme
 * @param {Uint8Array} args.spki
 * @param {Uint8Array} args.signature
 * @param {Uint8Array} args.content
 * @returns {Promise<true>}
 */
export async function verifyHandshakeSignature({ scheme, spki, signature, content }) {
  const params = SIG_SCHEME_PARAMS[scheme];
  if (!params) {
    throw new TlsUnsupportedError(
      codes.TLS_SIGALG_UNSUPPORTED,
      `server signed the handshake with ${describeSigScheme(scheme)}, which is not implemented; ` +
        `offered ${SUPPORTED_SIG_SCHEMES.map(describeSigScheme).join(', ')}`,
      { scheme },
    );
  }
  let key;
  try {
    key = await crypto.subtle.importKey('spki', spki, params.import, false, ['verify']);
  } catch (cause) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `certificate public key cannot be used with ${describeSigScheme(scheme)}: ${cause?.message}`,
      { scheme },
    );
  }

  const sigBytes =
    params.format === 'ecdsa-der'
      ? ecdsaDerToRaw(
          signature,
          params.curveOrderLen,
          (why) =>
            new TlsError(
              codes.TLS_HANDSHAKE,
              `handshake signature (${describeSigScheme(scheme)}) is not a well-formed ECDSA-Sig-Value: ${why}`,
              { scheme },
            ),
        )
      : signature;

  const ok = await crypto.subtle.verify(params.verify, key, sigBytes, content);
  if (!ok) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `handshake signature (${describeSigScheme(scheme)}) does not verify against the certificate public key`,
      { scheme },
    );
  }
  return true;
}

// ------------------------------------------------------------------ TLS 1.2 ServerKeyExchange

/**
 * Parse TLS 1.2 named-curve ECDHE ServerKeyExchange (RFC 8422 s5.4).
 * @param {Uint8Array} body
 * @returns {{ group: number, publicKey: Uint8Array, signatureAlgorithm: number,
 *   signature: Uint8Array, signedParams: Uint8Array }}
 */
export function parseServerKeyExchangeEcdhe(body) {
  const c = new Cursor(body, 'ServerKeyExchange');
  const curveType = c.u8('curve_type');
  if (curveType !== 3) {
    throw new TlsUnsupportedError(
      codes.TLS_GROUP_UNSUPPORTED,
      `server used ECCurveType ${curveType} in ServerKeyExchange; only named_curve (3) is implemented`,
      { curveType },
    );
  }
  const group = c.u16('named_curve');
  const publicKey = c.vector(1, 'ECPoint');
  const signatureAlgorithm = c.u16('SignatureAndHashAlgorithm');
  const signature = c.vector(2, 'signature');
  c.end('ServerKeyExchange');
  const signedParams = body.subarray(0, 4 + publicKey.byteLength);
  return { group, publicKey, signatureAlgorithm, signature, signedParams };
}

/**
 * TLS 1.2 ServerKeyExchange signed payload: client_random || server_random || ServerECDHParams.
 * @param {Uint8Array} clientRandom
 * @param {Uint8Array} serverRandom
 * @param {Uint8Array} signedParams
 * @returns {Uint8Array}
 */
export function serverKeyExchangeContent(clientRandom, serverRandom, signedParams) {
  return concat([clientRandom, serverRandom, signedParams]);
}

/**
 * @param {Uint8Array} publicKey
 * @returns {Uint8Array}
 */
export function buildClientKeyExchange(publicKey) {
  return handshakeMessage(HANDSHAKE_TYPE.client_key_exchange, vector(1, publicKey));
}

/**
 * @param {Uint8Array} verifyData
 * @returns {Uint8Array}
 */
export function buildFinished(verifyData) {
  return handshakeMessage(HANDSHAKE_TYPE.finished, verifyData);
}

/**
 * Constant-time Finished verify_data comparison.
 * @param {Uint8Array} received
 * @param {Uint8Array} expected
 * @returns {true}
 */
export function checkFinished(received, expected) {
  if (!timingSafeEqual(received, expected)) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      'peer Finished verify_data does not match; the handshake transcript differs, which means ' +
        'the connection was tampered with or the peer is not speaking the negotiated parameters',
    );
  }
  return true;
}

/**
 * Validate negotiated ALPN protocol against offered list.
 * @param {Map<number, Uint8Array>} extensions
 * @param {string[]} offeredAlpn
 * @param {string} where
 * @returns {string | null}
 */
export function checkAlpn(extensions, offeredAlpn, where) {
  const ext = extensions.get(EXTENSION.alpn);
  if (!ext) return null;
  const selected = decodeAlpn(ext);
  if (!offeredAlpn.includes(selected)) {
    throw new TlsError(
      codes.TLS_ALPN,
      `server selected ALPN protocol "${selected}" in ${where}, which was not offered ` +
        `(offered ${offeredAlpn.map((p) => `"${p}"`).join(', ')})`,
      { selected, offeredAlpn },
    );
  }
  return selected;
}

export { GROUP_PARAMS };
