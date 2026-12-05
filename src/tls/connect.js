// TLS version negotiation: one ClientHello, one ServerHello, dispatch to TLS 1.3 or 1.2.

import { TlsError, TlsUnsupportedError, codes } from '../errors.js';
import { RecordLayer } from './record.js';
import { Transcript } from './transcript.js';
import {
  ALPN_HTTP11,
  CIPHER,
  CIPHER_PARAMS,
  GROUP,
  HANDSHAKE_TYPE,
  SUPPORTED_GROUPS,
  TLS12,
  TLS12_CIPHERS,
  TLS13,
  TLS13_CIPHERS,
  TLS13_CIPHERS_WITH_CHACHA,
} from './constants.js';
import {
  buildClientHelloWithPsk,
  expectHandshakeMessage,
  generateKeyShare,
  negotiateCipher,
  negotiateVersion,
  parseServerHello,
} from './handshake-messages.js';
import { describeVersion } from './extensions.js';
import { earlySecret, hashLength, resumptionBinderKey } from './keyschedule.js';
import { DEFAULT_OFFER_GROUPS, continueTls13 } from './handshake.js';
import { continueTls12, refuseHelloRequest } from './handshake12.js';

const DEFAULT_VERSIONS = [TLS13, TLS12];
const isTls13Cipher = (c) => c >= 0x1301 && c <= 0x1305;

function normalizeVersions(input) {
  if (input === undefined) return DEFAULT_VERSIONS;
  if (!Array.isArray(input) || input.length === 0) {
    throw new TlsError(
      codes.CONFIG_INVALID,
      'options.versions must be a non-empty array of TLS versions to offer',
    );
  }
  const out = [];
  for (const v of input) {
    if (v !== TLS13 && v !== TLS12) {
      throw new TlsUnsupportedError(
        codes.TLS_VERSION_UNSUPPORTED,
        `cannot offer ${describeVersion(v)}: only TLS 1.3 and TLS 1.2 are implemented. ` +
          'TLS 1.0 and 1.1 have no AEAD cipher suites, and SSL is long dead.',
        { version: v },
      );
    }
    if (!out.includes(v)) out.push(v);
  }
  return out.sort((a, b) => b - a);
}

/**
 * A byte duplex: what every layer in this package consumes and produces.
 * @typedef {{ readable: ReadableStream<Uint8Array>,
 *             writable: WritableStream<Uint8Array> }} ByteDuplex
 */

/**
 * Handshake configuration options.
 * @typedef {object} TlsOptions
 * @property {number[]} [versions] versions to offer, from `TLS13` / `TLS12`. Default both.
 * @property {string[]} [alpn] ALPN protocols to offer. Default `['http/1.1']`.
 * @property {number[]} [groups] supported_groups, in preference order.
 * @property {number[]} [offerGroups] groups to send an actual key_share for.
 * @property {number[]} [ciphers] cipher suites to offer, in preference order.
 * @property {number[]} [omitExtensions] extension types to omit from ClientHello.
 * @property {boolean} [allowUnperformableCiphers] permit offering unimplemented suites for fingerprint fidelity.
 * @property {Uint8Array[]} [extraExtensions] pre-encoded ClientHello extensions.
 * @property {number[]} [sigSchemes] signature_algorithms to offer, in preference order.
 * @property {boolean | number} [grease] send GREASE (RFC 8701) values; a number seeds deterministically.
 * @property {readonly number[] | 'shuffle'} [extensionOrder] ClientHello extension order or `'shuffle'`.
 * @property {Uint8Array} [clientRandom] fixed ClientHello.random for reproducible handshakes.
 * @property {Uint8Array} [legacySessionId] fixed legacy_session_id (0..32 bytes).
 * @property {boolean} [compatibilityCcs] send middlebox-compatibility ChangeCipherSpec (default true).
 * @property {number} [maxHandshakeMessage] per-message cap.
 * @property {number} [maxKeyUpdates] received KeyUpdates cap.
 * @property {number} [maxTranscriptBytes] cap on buffered handshake transcript.
 * @property {number} [pullBytes] ByteReader BYOB pull size.
 * @property {null | ((type: number, length: number) => number)} [padding] TLS 1.3 record padding policy.
 * @property {number} [shutdownGraceMs] courtesy alert/FIN deadline on close/abort (ms).
 * @property {ResumptionOffer} [psk] resumption PSK to offer (TLS 1.3 only).
 * @property {(ticket: CapturedTicket) => void} [onSessionTicket] NewSessionTicket callback.
 */

/**
 * A resumption PSK ready to offer, as produced by TicketStore.
 * @typedef {object} ResumptionOffer
 * @property {Uint8Array} identity
 * @property {Uint8Array} psk
 * @property {import('./keyschedule.js').ScheduleHash} hash
 * @property {() => number} obfuscatedTicketAge
 * @property {object} [peer]
 */

/**
 * Captured NewSessionTicket reduced to a usable PSK.
 * @typedef {object} CapturedTicket
 * @property {Uint8Array} identity
 * @property {Uint8Array} psk
 * @property {import('./keyschedule.js').ScheduleHash} hash
 * @property {number} cipherSuite
 * @property {number} lifetimeSec
 * @property {number} ageAdd
 * @property {number | null} maxEarlyDataSize
 * @property {string | null} alpnProtocol
 * @property {object} peer
 */

/**
 * Injectable nondeterminism and non-WebCrypto primitives.
 * @typedef {object} TlsDeps
 * @property {(n: number) => Uint8Array} [randomBytes]
 * @property {(algorithm: object, group: number) => Promise<CryptoKeyPair>} [generateKeyPair]
 * @property {{ chacha20?: import('./aead.js').AeadOptions['impl'] }} [aead]
 * @property {{ x25519mlkem768?: import('./hybrid.js').MlKem768 }} [kem]
 */

/**
 * Negotiated TLS session metadata.
 * @typedef {object} TlsSessionInfo
 * @property {number} version
 * @property {number} cipherSuite
 * @property {number} group
 * @property {string | null} alpnProtocol
 * @property {string} hostname
 * @property {boolean} [certificateRequested]
 * @property {boolean} [extendedMasterSecret]
 * @property {boolean} [resumed]
 */

/**
 * Live TLS session: plaintext duplex plus negotiated metadata.
 * @typedef {object} TlsSession
 * @property {ReadableStream<Uint8Array>} readable
 * @property {WritableStream<Uint8Array>} writable
 * @property {import('./record.js').RecordLayer} record
 * @property {object} peer
 * @property {TlsSessionInfo} info
 * @property {() => Promise<void>} close
 */

/**
 * Run a TLS handshake over a byte duplex, negotiating TLS 1.3 or TLS 1.2.
 * @param {object} args
 * @param {ByteDuplex} args.transport
 * @param {string} args.hostname
 * @param {import('./handshake.js').VerifyPeer} args.verifyPeer
 * @param {TlsOptions} [args.options]
 * @param {TlsDeps} [args.deps]
 * @returns {Promise<TlsSession>}
 */
export async function connectTls({ transport, hostname, verifyPeer, options = {}, deps = {} }) {
  if (typeof verifyPeer !== 'function') {
    throw new TlsError(
      codes.CONFIG_INVALID,
      'connectTls requires a verifyPeer function; there is no unverified mode',
    );
  }
  const versions = normalizeVersions(options.versions);
  const record = new RecordLayer(transport, {
    maxHandshakeMessage: options.maxHandshakeMessage,
    maxKeyUpdates: options.maxKeyUpdates,
    pullBytes: options.pullBytes,
    padding: options.padding,
    shutdownGraceMs: options.shutdownGraceMs,
    allowCompatCcs: false,
    aeadImpls: deps.aead ?? null,
  });
  record.setVersion(versions.includes(TLS12) ? TLS12 : TLS13);
  try {
    return await drive({ record, hostname, verifyPeer, options, deps, versions });
  } catch (err) {
    try {
      await record.abort();
    } catch {
      /* transport already unusable */
    }
    throw err;
  }
}

async function drive({ record, hostname, verifyPeer, options, deps, versions }) {
  const offers13 = versions.includes(TLS13);
  const offers12 = versions.includes(TLS12);
  const alpn = options.alpn ?? [ALPN_HTTP11];
  const chacha = deps.aead?.chacha20;
  const mlkem = deps.kem?.x25519mlkem768;

  let groups =
    options.groups ?? (mlkem ? [GROUP.x25519mlkem768, ...SUPPORTED_GROUPS] : SUPPORTED_GROUPS);
  let offerGroups =
    options.offerGroups ?? (mlkem ? [GROUP.x25519mlkem768, SUPPORTED_GROUPS[0]] : DEFAULT_OFFER_GROUPS);
  if (!mlkem) {
    groups = groups.filter((g) => g !== GROUP.x25519mlkem768);
    offerGroups = offerGroups.filter((g) => g !== GROUP.x25519mlkem768);
  }

  let ciphers = options.ciphers ?? [
    ...(offers13 ? (chacha ? TLS13_CIPHERS_WITH_CHACHA : TLS13_CIPHERS) : []),
    ...(offers12 ? TLS12_CIPHERS : []),
  ];
  if (options.ciphers && !options.allowUnperformableCiphers) {
    const unperformable = ciphers.filter((c) => !CIPHER_PARAMS[c]);
    if (unperformable.length) {
      throw new TlsError(
        codes.CONFIG_INVALID,
        `tls.ciphers offers ${unperformable.map((c) => `0x${c.toString(16).padStart(4, '0')}`).join(', ')}, ` +
          'which this package cannot perform.',
        { unperformable },
      );
    }
    if (!chacha && ciphers.includes(CIPHER.TLS_CHACHA20_POLY1305_SHA256)) {
      throw new TlsError(
        codes.CONFIG_INVALID,
        'tls.ciphers offers TLS_CHACHA20_POLY1305_SHA256 but no ChaCha20 implementation was ' +
          'supplied. Pass one through `ciphers: { chacha20 }`, or drop the suite from the list.',
      );
    }
  }

  // --- resumption offer ----------------------------------------------------------------------
  let pskOffer = null;
  if (options.psk) {
    const { identity, psk, hash, obfuscatedTicketAge, peer } = options.psk;
    if (!offers13) {
      throw new TlsError(
        codes.CONFIG_INVALID,
        'options.psk offers a TLS 1.3 resumption PSK but TLS 1.3 is not among the offered versions',
      );
    }
    const usable = ciphers.some(
      (c) =>
        isTls13Cipher(c) &&
        CIPHER_PARAMS[c]?.hash === hash &&
        (c !== CIPHER.TLS_CHACHA20_POLY1305_SHA256 || Boolean(chacha)),
    );
    if (!usable) {
      throw new TlsError(
        codes.CONFIG_INVALID,
        `options.psk was minted under ${hash} but no offered TLS 1.3 cipher suite uses that hash`,
        { hash, ciphers },
      );
    }
    const early = await earlySecret(hash, psk);
    pskOffer = {
      identity,
      psk,
      hash,
      obfuscatedTicketAge,
      peer: peer ?? null,
      earlySecret: early,
      binderKey: await resumptionBinderKey(hash, early),
      binderLen: hashLength(hash),
    };
  }

  // --- ClientHello ---------------------------------------------------------------------------
  const keyShares = offers13
    ? await Promise.all(offerGroups.map((g) => generateKeyShare(g, deps)))
    : [];
  const hello = await buildClientHelloWithPsk(
    {
      hostname,
      keyShares,
      groups,
      alpn,
      ciphers,
      extraExtensions: options.extraExtensions ?? [],
      omitExtensions: options.omitExtensions ?? [],
      versions,
      extensionOrder: options.extensionOrder,
      sigSchemes: options.sigSchemes,
      grease: options.grease ?? false,
      random: options.clientRandom,
      legacySessionId: options.legacySessionId,
      randomBytes: deps.randomBytes,
    },
    pskOffer,
  );
  await record.writeHandshake([hello.message]);

  // --- ServerHello: negotiate version & cipher, then dispatch --------------------------------
  const first = expectHandshakeMessage(
    await record.nextHandshakeMessage(),
    HANDSHAKE_TYPE.server_hello,
    'ServerHello',
    { onHelloRequest: offers12 ? refuseHelloRequest : null },
  );
  const sh = parseServerHello(first.body);

  if (sh.isHelloRetryRequest && !offers13) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      'ServerHello.random is the TLS 1.3 HelloRetryRequest sentinel, which cannot occur in an honest TLS 1.2 handshake',
    );
  }

  // Run negotiateVersion on BOTH ServerHello and HRR (RFC 8446 s4.1.3/4.1.4: HRR must carry
  // legacy_version 0x0303 and supported_versions 0x0304).
  const version = negotiateVersion(sh, { offeredVersions: versions });
  if (sh.isHelloRetryRequest && version !== TLS13) {
    throw new TlsUnsupportedError(
      codes.TLS_VERSION_UNSUPPORTED,
      `HelloRetryRequest must select TLS 1.3 via supported_versions, got ${describeVersion(version)}`,
      { version },
    );
  }

  const { suite, params } = negotiateCipher(sh, { offeredCiphers: hello.offeredCiphers, version });
  const transcript = new Transcript(params.hash, { maxBytes: options.maxTranscriptBytes });
  transcript.update(hello.message);

  const ctx = {
    record,
    transcript,
    hello,
    serverHello: sh,
    rawServerHello: first.raw,
    suite,
    params,
    hostname,
    verifyPeer,
    options,
    deps,
    offer: {
      versions,
      ciphers: hello.offeredCiphers,
      groups,
      offerGroups,
      alpn,
      keyShares,
      psk: pskOffer,
    },
  };

  if (version === TLS13) {
    record.setVersion(TLS13);
    record.setAllowCompatCcs(true);
    return continueTls13(ctx);
  }
  return continueTls12(ctx);
}
