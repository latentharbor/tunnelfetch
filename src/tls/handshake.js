// TLS 1.3 client handshake driver (RFC 8446).

import { TlsError, TlsUnsupportedError, codes, hex16 } from '../errors.js';
import { EXTENSION, HANDSHAKE_TYPE, SIG_SCHEME, SUPPORTED_GROUPS, TLS13 } from './constants.js';
import {
  deriveHandshakeSecret,
  earlySecret,
  emptyHash,
  hkdfExpandLabelWithKey,
  hkdfExtract,
  hmac,
  importHmacKey,
  resumptionPsk,
  trafficAndFinishedKeys,
} from './keyschedule.js';
import {
  buildClientHelloWithPsk,
  certificateVerifyContent,
  checkAlpn,
  checkFinished,
  checkServerNameEcho,
  checkSessionIdEcho,
  createTlsSession,
  deriveSharedSecret,
  describeHandshakeType,
  expectHandshakeMessage,
  generateKeyShare,
  negotiateCipher,
  negotiateVersion,
  parseCertificate13,
  parseCertificateRequest13,
  parseCertificateVerify,
  parseHelloRetryRequest,
  parseNewSessionTicket,
  parseServerHello,
  selectServerKeyShare,
  verifyHandshakeSignature,
  verifyPeerSpki,
} from './handshake-messages.js';
import {
  decodeExtensionBlock,
  decodeServerPreSharedKey,
  describeSigScheme,
  describeVersion,
  rejectUnofferedExtensions,
} from './extensions.js';
import { Builder, Cursor, handshakeMessage } from './wire.js';
import { connectTls } from './connect.js';

/** Default key_share offer: X25519 only (HRR recovers any other group). */
export const DEFAULT_OFFER_GROUPS = [SUPPORTED_GROUPS[0]];

/** RFC 8446 s4.4.3: RSASSA-PKCS1-v1_5 algorithms MUST NOT be used in TLS 1.3 CertificateVerify. */
const TLS13_FORBIDDEN_SIG_SCHEMES = new Set([
  SIG_SCHEME.rsa_pkcs1_sha256,
  SIG_SCHEME.rsa_pkcs1_sha384,
  SIG_SCHEME.rsa_pkcs1_sha512,
]);

/** RFC 8446 s4.2 extension allowlists for HelloRetryRequest and TLS 1.3 ServerHello. */
const HRR_ALLOWED_EXTENSIONS = new Set([
  EXTENSION.supported_versions,
  EXTENSION.key_share,
  EXTENSION.cookie,
]);
const SH13_ALLOWED_EXTENSIONS = new Set([
  EXTENSION.supported_versions,
  EXTENSION.key_share,
  EXTENSION.pre_shared_key,
]);

/** RFC 8446 s4.2 extensions that MUST NOT appear in EncryptedExtensions. */
const EE_FORBIDDEN_EXTENSIONS = new Set([
  EXTENSION.key_share,
  EXTENSION.supported_versions,
  EXTENSION.pre_shared_key,
  EXTENSION.signature_algorithms,
  EXTENSION.signature_algorithms_cert,
  EXTENSION.psk_key_exchange_modes,
  EXTENSION.renegotiation_info,
  EXTENSION.extended_master_secret,
  EXTENSION.ec_point_formats,
  EXTENSION.cookie,
  EXTENSION.signed_certificate_timestamp,
]);

/**
 * Injected peer trust verifier. Must throw to reject; resolves with the validated leaf SPKI.
 * @typedef {(chain: Uint8Array[], hostname: string,
 *   details?: { ocspResponse: Uint8Array | null })
 *   => Promise<{ spki: { spkiDer: Uint8Array } }>} VerifyPeer
 */

/**
 * Shared handshake context passed from connect.js to continueTls13 / continueTls12.
 * @typedef {object} HandshakeContext
 * @property {import('./record.js').RecordLayer} record
 * @property {import('./transcript.js').Transcript} transcript
 * @property {import('./handshake-messages.js').ClientHello} hello
 * @property {import('./handshake-messages.js').ServerHello} serverHello
 * @property {Uint8Array} rawServerHello
 * @property {number} suite
 * @property {import('./constants.js').CipherParams} params
 * @property {string} hostname
 * @property {VerifyPeer} verifyPeer
 * @property {import('./connect.js').TlsOptions} options
 * @property {import('./connect.js').TlsDeps} deps
 * @property {{ versions: number[], ciphers: number[], groups: number[], offerGroups: number[],
 *   alpn: string[], keyShares: import('./handshake-messages.js').KeyShare[],
 *   psk: OfferedPsk | null }} offer
 */

/**
 * Prepared resumption PSK offer with pre-derived Early Secret and binder key.
 * @typedef {object} OfferedPsk
 * @property {Uint8Array} identity
 * @property {Uint8Array} psk
 * @property {import('./keyschedule.js').ScheduleHash} hash
 * @property {() => number} obfuscatedTicketAge
 * @property {object | null} peer
 * @property {Uint8Array} earlySecret
 * @property {Uint8Array} binderKey
 * @property {number} binderLen
 */

/** Enforce RFC 8446 s4.2 allowlist on HelloRetryRequest or TLS 1.3 ServerHello extensions. */
function checkAllowedExtensions(extensions, allowed, where) {
  for (const type of extensions.keys()) {
    if (!allowed.has(type)) {
      throw new TlsError(
        codes.TLS_HANDSHAKE,
        `${where} contains extension ${hex16(type)}, which is not permitted in ${where} (RFC 8446 s4.2)`,
        { where, extension: type },
      );
    }
  }
}

/**
 * Create a NewSessionTicket handler in its own closure so long-lived connections never retain
 * handshake locals, and clear `transcript` and `masterKey` once `resMaster` is derived.
 */
function createTicketHandler(
  hash,
  hashLen,
  suite,
  alpnProtocol,
  peer,
  masterKey,
  transcript,
  onSessionTicket,
) {
  let resMaster = null;
  let pendingKey = masterKey;
  let pendingTranscript = transcript;
  return async ({ body }) => {
    const t = parseNewSessionTicket(body);
    if (!resMaster) {
      const th = await pendingTranscript.hash();
      resMaster = await hkdfExpandLabelWithKey(hash, pendingKey, 'res master', th, hashLen);
      pendingKey = null;
      pendingTranscript = null;
    }
    onSessionTicket({
      identity: t.ticket,
      psk: await resumptionPsk(hash, resMaster, t.nonce),
      hash,
      cipherSuite: suite,
      lifetimeSec: t.lifetimeSec,
      ageAdd: t.ageAdd,
      maxEarlyDataSize: t.maxEarlyDataSize,
      alpnProtocol,
      peer,
    });
  };
}

/**
 * Run a TLS 1.3 handshake over a byte duplex (`options.versions` is pinned to `[TLS13]`).
 * @param {object} args
 * @param {import('./connect.js').ByteDuplex} args.transport
 * @param {string} args.hostname
 * @param {VerifyPeer} args.verifyPeer
 * @param {import('./connect.js').TlsOptions} [args.options]
 * @param {import('./connect.js').TlsDeps} [args.deps]
 * @returns {Promise<import('./connect.js').TlsSession>}
 */
export async function handshakeTls13({ transport, hostname, verifyPeer, options = {}, deps = {} }) {
  if (typeof verifyPeer !== 'function') {
    throw new TlsError(
      codes.CONFIG_INVALID,
      'handshakeTls13 requires a verifyPeer function; there is no unverified mode',
    );
  }
  return connectTls({
    transport,
    hostname,
    verifyPeer,
    deps,
    options: { ...options, versions: [TLS13] },
  });
}

/**
 * Continue a TLS 1.3 handshake from the first ServerHello or HelloRetryRequest.
 * @param {HandshakeContext} ctx
 * @returns {Promise<import('./connect.js').TlsSession>}
 */
export async function continueTls13(ctx) {
  const { record, transcript, hostname, verifyPeer, options, deps } = ctx;
  const { versions, ciphers, groups, offerGroups, alpn } = ctx.offer;
  let { hello, serverHello: sh, rawServerHello, suite, params } = ctx;
  let { keyShares } = ctx.offer;
  let hash = params.hash;
  let offeredPsk = ctx.offer.psk ?? null;

  // --- HelloRetryRequest ---------------------------------------------------------------------
  if (sh.isHelloRetryRequest) {
    // RFC 8446 s4.2: HRR may only carry supported_versions, key_share, and cookie (cookie is
    // server-originated and not offered in CH1).
    checkAllowedExtensions(sh.extensions, HRR_ALLOWED_EXTENSIONS, 'HelloRetryRequest');
    const hrrAllowedOffered = new Set(hello.offeredExtensions);
    hrrAllowedOffered.add(EXTENSION.cookie);
    rejectUnofferedExtensions(sh.extensions, hrrAllowedOffered, 'HelloRetryRequest');

    const { group, cookie } = parseHelloRetryRequest(sh, { offeredGroups: groups });
    if (offerGroups.includes(group)) {
      throw new TlsError(
        codes.TLS_HANDSHAKE,
        `HelloRetryRequest demanded group ${hex16(group)}, for which a key share was already sent; the server is looping`,
        { group },
      );
    }
    checkSessionIdEcho(sh, hello.legacySessionId);

    await transcript.replaceWithMessageHash();
    transcript.update(rawServerHello);

    if (offeredPsk && offeredPsk.hash !== params.hash) offeredPsk = null;

    keyShares = [await generateKeyShare(group, deps)];
    // RFC 8446 s4.1.2: ClientHello2 reproduces random, session id, GREASE values, and extension order.
    hello = await buildClientHelloWithPsk(
      {
        hostname,
        keyShares,
        groups,
        alpn,
        ciphers,
        versions,
        extensionOrder: hello.emittedExtensionOrder,
        sigSchemes: options.sigSchemes,
        grease: hello.greaseSeed,
        random: hello.clientRandom,
        legacySessionId: hello.legacySessionId,
        omitExtensions: options.omitExtensions ?? [],
        extraExtensions: [
          ...(options.extraExtensions ?? []),
          ...(cookie ? [cookieExtension(cookie)] : []),
        ],
        randomBytes: deps.randomBytes,
      },
      offeredPsk,
      transcript,
    );
    transcript.update(hello.message);
    await record.writeHandshake([hello.message]);

    const second = expectHandshakeMessage(
      await record.nextHandshakeMessage(),
      HANDSHAKE_TYPE.server_hello,
      'ServerHello',
    );
    rawServerHello = second.raw;
    sh = parseServerHello(second.body);
    if (sh.isHelloRetryRequest) {
      throw new TlsError(codes.TLS_HANDSHAKE, 'server sent a second HelloRetryRequest');
    }
    const again = negotiateCipher(sh, { offeredCiphers: ciphers, version: TLS13 });
    if (again.suite !== suite) {
      throw new TlsError(
        codes.TLS_CIPHER_UNSUPPORTED,
        `ServerHello selected ${hex16(again.suite)} after HelloRetryRequest selected ${hex16(suite)}`,
        { hrr: suite, serverHello: again.suite },
      );
    }
    ({ suite, params } = again);
    hash = params.hash;

    const version = negotiateVersion(sh, { offeredVersions: versions });
    if (version !== TLS13) {
      throw new TlsUnsupportedError(
        codes.TLS_VERSION_UNSUPPORTED,
        `server negotiated ${describeVersion(version)} in the ServerHello after its HelloRetryRequest`,
        { version },
      );
    }
  }

  // --- ServerHello validation & PSK ----------------------------------------------------------
  checkSessionIdEcho(sh, hello.legacySessionId);

  let acceptedPsk = null;
  const pskExt = sh.extensions.get(EXTENSION.pre_shared_key);
  if (pskExt !== undefined) {
    if (!offeredPsk) {
      throw new TlsError(
        codes.TLS_PSK,
        'ServerHello selected a pre-shared key, but the ClientHello it answers offered none',
      );
    }
    const selected = decodeServerPreSharedKey(pskExt);
    if (selected !== 0) {
      throw new TlsError(
        codes.TLS_PSK,
        `ServerHello selected pre-shared key identity ${selected}, but only one identity (index 0) was offered`,
        { selected },
      );
    }
    if (params.hash !== offeredPsk.hash) {
      throw new TlsError(
        codes.TLS_PSK,
        `ServerHello accepted the offered PSK but selected cipher suite ${hex16(suite)} ` +
          `(${params.hash}), while the PSK was minted under ${offeredPsk.hash}; a PSK may only ` +
          'be used with the hash it was derived for (RFC 8446 s4.2.11)',
        { suite, suiteHash: params.hash, pskHash: offeredPsk.hash },
      );
    }
    acceptedPsk = offeredPsk;
  }

  // RFC 8446 s4.2: TLS 1.3 ServerHello may only carry offered extensions from {supported_versions, key_share, pre_shared_key}.
  checkAllowedExtensions(sh.extensions, SH13_ALLOWED_EXTENSIONS, 'ServerHello');
  rejectUnofferedExtensions(sh.extensions, hello.offeredExtensions, 'ServerHello');

  transcript.update(rawServerHello);

  // --- key exchange & handshake traffic keys -------------------------------------------------
  const server = selectServerKeyShare(sh, keyShares);
  const shared = await deriveSharedSecret(server.group, server.privateKey, server.keyExchange, deps);

  const early = acceptedPsk ? acceptedPsk.earlySecret : await earlySecret(hash);
  const handshakeSecret = await deriveHandshakeSecret(hash, early, shared);
  const hsKey = await importHmacKey(hash, handshakeSecret);
  const shTranscriptHash = await transcript.hash();
  const [clientHsSecret, serverHsSecret] = await Promise.all([
    hkdfExpandLabelWithKey(hash, hsKey, 'c hs traffic', shTranscriptHash, params.hashLen),
    hkdfExpandLabelWithKey(hash, hsKey, 's hs traffic', shTranscriptHash, params.hashLen),
  ]);
  const serverHsKeys = await trafficAndFinishedKeys(
    hash,
    serverHsSecret,
    params.keyLen,
    params.ivLen,
  );
  await record.setReceiveKeys({ cipher: suite, key: serverHsKeys.key, iv: serverHsKeys.iv });

  // --- server flight -------------------------------------------------------------------------
  const ee = expectHandshakeMessage(
    await record.nextHandshakeMessage(),
    HANDSHAKE_TYPE.encrypted_extensions,
    'EncryptedExtensions',
  );
  transcript.update(ee.raw);
  const eeCursor = new Cursor(ee.body, 'EncryptedExtensions');
  const eeExts = decodeExtensionBlock(eeCursor.vector(2, 'extensions'), 'EncryptedExtensions');
  eeCursor.end('EncryptedExtensions');
  rejectUnofferedExtensions(eeExts, hello.offeredExtensions, 'EncryptedExtensions');
  if (eeExts.has(EXTENSION.status_request)) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      'server sent status_request in EncryptedExtensions; in TLS 1.3 a stapled certificate ' +
        "status belongs in the leaf's CertificateEntry (RFC 8446 s4.4.2.1)",
      { extension: EXTENSION.status_request },
    );
  }
  for (const type of eeExts.keys()) {
    if (EE_FORBIDDEN_EXTENSIONS.has(type)) {
      throw new TlsError(
        codes.TLS_HANDSHAKE,
        `EncryptedExtensions contains illegal extension ${hex16(type)} (RFC 8446 s4.2)`,
        { extension: type },
      );
    }
  }
  checkServerNameEcho(eeExts, 'EncryptedExtensions');
  const alpnProtocol = checkAlpn(eeExts, alpn, 'EncryptedExtensions');

  let next = await record.nextHandshakeMessage();
  /** @type {Uint8Array | null} */
  let certRequestContext = null;
  let peer;
  if (acceptedPsk) {
    if (
      next &&
      !('ccs' in next && next.ccs) &&
      (next.type === HANDSHAKE_TYPE.certificate || next.type === HANDSHAKE_TYPE.certificate_request)
    ) {
      throw new TlsError(
        codes.TLS_PSK,
        `server resumed with the offered pre-shared key but then sent ${describeHandshakeType(next.type)}; ` +
          'a PSK handshake must not carry certificate messages (RFC 8446 s2.2, s4.3.2)',
        { type: next.type },
      );
    }
    peer = acceptedPsk.peer;
  } else {
    if (next && !('ccs' in next && next.ccs) && next.type === HANDSHAKE_TYPE.certificate_request) {
      certRequestContext = parseCertificateRequest13(next.body).context;
      transcript.update(next.raw);
      next = await record.nextHandshakeMessage();
    }

    const certMsg = expectHandshakeMessage(next, HANDSHAKE_TYPE.certificate, 'Certificate');
    transcript.update(certMsg.raw);
    const { chain, ocspResponse } = parseCertificate13(certMsg.body, {
      offeredExtensions: hello.offeredExtensions,
    });
    const transcriptThroughCertificate = await transcript.hash();

    const cv = expectHandshakeMessage(
      await record.nextHandshakeMessage(),
      HANDSHAKE_TYPE.certificate_verify,
      'CertificateVerify',
    );
    const { algorithm, signature } = parseCertificateVerify(cv.body);
    transcript.update(cv.raw);

    // Trust before signature verification; enforce RFC 8446 s4.4.3 scheme rules.
    const verified = await verifyPeerSpki(verifyPeer, chain, hostname, ocspResponse);
    peer = verified.peer;
    if (TLS13_FORBIDDEN_SIG_SCHEMES.has(algorithm)) {
      throw new TlsUnsupportedError(
        codes.TLS_SIGALG_UNSUPPORTED,
        `server signed CertificateVerify with ${describeSigScheme(algorithm)}, which is forbidden in TLS 1.3 (RFC 8446 s4.4.3)`,
        { scheme: algorithm },
      );
    }
    if (!hello.offeredSigSchemes.includes(algorithm)) {
      throw new TlsUnsupportedError(
        codes.TLS_SIGALG_UNSUPPORTED,
        `server signed CertificateVerify with ${describeSigScheme(algorithm)}, which was not offered in signature_algorithms`,
        { scheme: algorithm },
      );
    }
    await verifyHandshakeSignature({
      scheme: algorithm,
      spki: verified.spki,
      signature,
      content: certificateVerifyContent(transcriptThroughCertificate, true),
    });

    next = await record.nextHandshakeMessage();
  }

  const sf = expectHandshakeMessage(next, HANDSHAKE_TYPE.finished, 'server Finished');
  const expectedFinished = await hmac(hash, serverHsKeys.finishedKey, await transcript.hash());
  checkFinished(sf.body, expectedFinished);
  transcript.update(sf.raw);

  // Derive master secret (reusing hsKey) and client handshake keys in parallel.
  const [derivedHs, clientHsKeys, serverFinHash] = await Promise.all([
    hkdfExpandLabelWithKey(hash, hsKey, 'derived', await emptyHash(hash), params.hashLen),
    trafficAndFinishedKeys(hash, clientHsSecret, params.keyLen, params.ivLen),
    transcript.hash(),
  ]);
  const masterSecret = await hkdfExtract(hash, derivedHs, new Uint8Array(params.hashLen));
  const masterKey = await importHmacKey(hash, masterSecret);
  const [clientAppSecret, serverAppSecret] = await Promise.all([
    hkdfExpandLabelWithKey(hash, masterKey, 'c ap traffic', serverFinHash, params.hashLen),
    hkdfExpandLabelWithKey(hash, masterKey, 's ap traffic', serverFinHash, params.hashLen),
  ]);

  // --- client flight -------------------------------------------------------------------------
  if (options.compatibilityCcs !== false) await record.writeChangeCipherSpec();
  await record.setSendKeys({ cipher: suite, key: clientHsKeys.key, iv: clientHsKeys.iv });

  const clientFlight = [];
  if (certRequestContext !== null) {
    const empty = handshakeMessage(
      HANDSHAKE_TYPE.certificate,
      new Builder().vector(1, certRequestContext).vector(3, new Uint8Array(0)).build(),
    );
    clientFlight.push(empty);
    transcript.update(empty);
  }
  const clientFinished = handshakeMessage(
    HANDSHAKE_TYPE.finished,
    await hmac(hash, clientHsKeys.finishedKey, await transcript.hash()),
  );
  clientFlight.push(clientFinished);
  transcript.update(clientFinished);
  await record.writeHandshake(clientFlight);

  await Promise.all([
    record.setSendKeys({ cipher: suite, secret: clientAppSecret }),
    record.setReceiveKeys({ cipher: suite, secret: serverAppSecret }),
  ]);
  record.markHandshakeComplete();

  if (options.onSessionTicket) {
    record.setPostHandshake(
      createTicketHandler(
        hash,
        params.hashLen,
        suite,
        alpnProtocol ?? null,
        peer,
        masterKey,
        transcript,
        options.onSessionTicket,
      ),
    );
  }

  return createTlsSession(record, peer, {
    version: TLS13,
    cipherSuite: suite,
    group: server.group,
    alpnProtocol: alpnProtocol ?? null,
    certificateRequested: certRequestContext !== null,
    hostname,
    resumed: acceptedPsk !== null,
  });
}

/** Encode a HelloRetryRequest cookie verbatim for ClientHello2 (RFC 8446 s4.2.2). */
function cookieExtension(cookie) {
  return new Builder().u16(EXTENSION.cookie).vector(2, cookie).build();
}
