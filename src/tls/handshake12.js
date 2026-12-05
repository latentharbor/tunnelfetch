// TLS 1.2 client handshake driver (ECDHE + AEAD only, no renegotiation, no resumption).

import { TlsError, TlsUnsupportedError, codes, hex16 } from '../errors.js';
import {
  CIPHER_NAME,
  EXTENSION,
  GROUP_NAME,
  GROUP_PARAMS,
  HANDSHAKE_TYPE,
  SIG_SCHEME,
  TLS12,
} from './constants.js';
import {
  extendedMasterSecret12,
  keyBlock12,
  masterSecret12,
  verifyData12,
} from './keyschedule.js';
import {
  buildClientKeyExchange,
  buildFinished,
  checkAlpn,
  checkFinished,
  checkServerNameEcho,
  createTlsSession,
  deriveSharedSecret,
  describeHandshakeType,
  expectHandshakeMessage,
  generateKeyShare,
  parseCertificate12,
  parseCertificateStatus,
  parseServerKeyExchangeEcdhe,
  serverKeyExchangeContent,
  verifyHandshakeSignature,
  verifyPeerSpki,
} from './handshake-messages.js';
import { describeSigScheme, rejectUnofferedExtensions } from './extensions.js';
import { equal } from '../util/bytes.js';
import { handshakeMessage, vector } from './wire.js';
import { connectTls } from './connect.js';

const HELLO_REQUEST = 0;

const describeSuite = (s) => `${hex16(s)}${CIPHER_NAME[s] ? ` (${CIPHER_NAME[s]})` : ''}`;

/** Authentication family per signature scheme (ECDSA/Ed25519 vs RSA/RSA-PSS). */
const SIG_KIND = {
  [SIG_SCHEME.ecdsa_secp256r1_sha256]: 'ecdsa',
  [SIG_SCHEME.ecdsa_secp384r1_sha384]: 'ecdsa',
  [SIG_SCHEME.ecdsa_secp521r1_sha512]: 'ecdsa',
  [SIG_SCHEME.ed25519]: 'ecdsa',
  [SIG_SCHEME.rsa_pkcs1_sha256]: 'rsa',
  [SIG_SCHEME.rsa_pkcs1_sha384]: 'rsa',
  [SIG_SCHEME.rsa_pkcs1_sha512]: 'rsa',
  [SIG_SCHEME.rsa_pss_rsae_sha256]: 'rsa',
  [SIG_SCHEME.rsa_pss_rsae_sha384]: 'rsa',
  [SIG_SCHEME.rsa_pss_rsae_sha512]: 'rsa',
  [SIG_SCHEME.rsa_pss_pss_sha256]: 'rsa',
  [SIG_SCHEME.rsa_pss_pss_sha384]: 'rsa',
  [SIG_SCHEME.rsa_pss_pss_sha512]: 'rsa',
};

const TLS13_ONLY_EXTENSIONS = [
  EXTENSION.key_share,
  EXTENSION.psk_key_exchange_modes,
  EXTENSION.pre_shared_key,
];

/**
 * Refuse HelloRequest at any point in a TLS 1.2 handshake (renegotiation is forbidden).
 * @returns {never}
 */
export function refuseHelloRequest() {
  throw new TlsError(
    codes.TLS_HANDSHAKE,
    'server sent HelloRequest; renegotiation is refused (CVE-2009-3555)',
    { type: HELLO_REQUEST },
  );
}

const expect12 = (msg, type, where) =>
  expectHandshakeMessage(msg, type, where, { onHelloRequest: refuseHelloRequest });

function expectCcs(msg) {
  if (msg === null) {
    throw new TlsError(
      codes.TLS_TRUNCATED,
      'server closed the connection while its ChangeCipherSpec was expected',
    );
  }
  if ('ccs' in msg && msg.ccs) return;
  if (msg.type === HELLO_REQUEST) refuseHelloRequest();
  throw new TlsError(
    codes.TLS_HANDSHAKE,
    `server sent handshake type ${describeHandshakeType(msg.type)} where its ChangeCipherSpec was ` +
      'expected; a Finished before the key change would arrive unprotected',
    { got: msg.type },
  );
}

/**
 * Run a TLS 1.2 handshake over a byte duplex (`options.versions` is pinned to `[TLS12]`).
 * @param {object} args
 * @param {import('./connect.js').ByteDuplex} args.transport
 * @param {string} args.hostname
 * @param {import('./handshake.js').VerifyPeer} args.verifyPeer
 * @param {import('./connect.js').TlsOptions} [args.options]
 * @param {import('./connect.js').TlsDeps} [args.deps]
 * @returns {Promise<import('./connect.js').TlsSession>}
 */
export async function handshakeTls12({ transport, hostname, verifyPeer, options = {}, deps = {} }) {
  if (typeof verifyPeer !== 'function') {
    throw new TlsError(
      codes.CONFIG_INVALID,
      'handshakeTls12 requires a verifyPeer function; there is no unverified mode',
    );
  }
  return connectTls({
    transport,
    hostname,
    verifyPeer,
    deps,
    options: { ...options, versions: [TLS12] },
  });
}

/**
 * Continue a TLS 1.2 handshake from the ServerHello.
 * @param {import('./handshake.js').HandshakeContext} ctx
 * @returns {Promise<import('./connect.js').TlsSession>}
 */
export async function continueTls12(ctx) {
  const { record, transcript, hello, serverHello: sh, rawServerHello, suite, params } = ctx;
  const { hostname, verifyPeer, deps } = ctx;
  const { alpn, groups } = ctx.offer;
  const hash = params.hash;

  // Reject abbreviated/resumed TLS 1.2 handshakes.
  if (
    hello.legacySessionId.byteLength > 0 &&
    equal(sh.legacySessionIdEcho, hello.legacySessionId)
  ) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      'server echoed our session id, which announces an abbreviated (resumed) handshake; ' +
        'session resumption is not supported and the handshake is never abbreviated',
    );
  }

  rejectUnofferedExtensions(sh.extensions, hello.offeredExtensions, 'ServerHello');

  for (const type of TLS13_ONLY_EXTENSIONS) {
    if (sh.extensions.has(type)) {
      throw new TlsError(
        codes.TLS_HANDSHAKE,
        `server echoed the TLS 1.3-only extension ${hex16(type)} in a ServerHello that negotiates TLS 1.2`,
        { extension: type },
      );
    }
  }

  checkServerNameEcho(sh.extensions, 'ServerHello');

  const reneg = sh.extensions.get(EXTENSION.renegotiation_info);
  if (reneg && !(reneg.byteLength === 1 && reneg[0] === 0x00)) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      'server sent a non-empty renegotiation_info, treating this connection as a renegotiation; renegotiation is refused',
      { length: reneg.byteLength },
    );
  }

  const emsEcho = sh.extensions.get(EXTENSION.extended_master_secret);
  if (emsEcho && emsEcho.byteLength !== 0) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `extended_master_secret extension_data must be empty, got ${emsEcho.byteLength} bytes`,
      { length: emsEcho.byteLength },
    );
  }
  const extendedMasterSecret = emsEcho !== undefined;

  const statusEcho = sh.extensions.get(EXTENSION.status_request);
  if (statusEcho && statusEcho.byteLength !== 0) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `status_request in a ServerHello must have empty extension_data (RFC 6066 s8), got ${statusEcho.byteLength} bytes`,
      { length: statusEcho.byteLength },
    );
  }

  const alpnProtocol = checkAlpn(sh.extensions, alpn, 'ServerHello');
  transcript.update(rawServerHello);

  // --- server flight -------------------------------------------------------------------------
  const certMsg = expect12(await record.nextHandshakeMessage(), HANDSHAKE_TYPE.certificate, 'Certificate');
  transcript.update(certMsg.raw);
  const chain = parseCertificate12(certMsg.body);

  let next = await record.nextHandshakeMessage();
  let ocspResponse = null;
  if (next !== null && !('ccs' in next && next.ccs) && next.type === HANDSHAKE_TYPE.certificate_status) {
    if (statusEcho === undefined) {
      throw new TlsError(
        codes.TLS_HANDSHAKE,
        'server sent CertificateStatus without echoing status_request in its ServerHello (RFC 6066 s8 requires the echo first)',
      );
    }
    ocspResponse = parseCertificateStatus(next.body, 'CertificateStatus');
    transcript.update(next.raw);
    next = await record.nextHandshakeMessage();
  }

  if (
    next !== null &&
    !('ccs' in next && next.ccs) &&
    (next.type === HANDSHAKE_TYPE.certificate_request ||
      next.type === HANDSHAKE_TYPE.server_hello_done)
  ) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `server omitted ServerKeyExchange under ${describeSuite(suite)}. Every suite this ` +
        'package offers is ECDHE: without ServerKeyExchange there is no ephemeral key and no ' +
        'forward secrecy, and static-RSA key transport is deliberately not implemented',
      { cipherSuite: suite, got: next.type },
    );
  }
  const skeMsg = expect12(next, HANDSHAKE_TYPE.server_key_exchange, 'ServerKeyExchange');
  transcript.update(skeMsg.raw);
  const ske = parseServerKeyExchangeEcdhe(skeMsg.body);
  if (GROUP_PARAMS[ske.group]?.kind === 'hybrid') {
    throw new TlsUnsupportedError(
      codes.TLS_GROUP_UNSUPPORTED,
      `server selected hybrid group ${hex16(ske.group)} (${GROUP_NAME[ske.group] ?? 'unknown'}) in TLS 1.2 ServerKeyExchange; hybrid groups are TLS 1.3 only`,
      { group: ske.group },
    );
  }
  if (!groups.includes(ske.group)) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `server chose group ${hex16(ske.group)} in ServerKeyExchange, which was not offered in supported_groups`,
      { group: ske.group },
    );
  }

  let certificateRequested = false;
  next = await record.nextHandshakeMessage();
  if (next !== null && !('ccs' in next && next.ccs) && next.type === HANDSHAKE_TYPE.certificate_request) {
    certificateRequested = true;
    transcript.update(next.raw);
    next = await record.nextHandshakeMessage();
  }
  const done = expect12(next, HANDSHAKE_TYPE.server_hello_done, 'ServerHelloDone');
  if (done.body.byteLength !== 0) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `ServerHelloDone must have an empty body, got ${done.body.byteLength} bytes`,
      { length: done.body.byteLength },
    );
  }
  transcript.update(done.raw);

  // --- trust, then ServerKeyExchange signature -----------------------------------------------
  const { peer, spki } = await verifyPeerSpki(verifyPeer, chain, hostname, ocspResponse);

  const scheme = ske.signatureAlgorithm;
  if (!hello.offeredSigSchemes.includes(scheme)) {
    throw new TlsUnsupportedError(
      codes.TLS_SIGALG_UNSUPPORTED,
      `server signed ServerKeyExchange with ${describeSigScheme(scheme)}, which was not offered in signature_algorithms`,
      { scheme },
    );
  }
  if (SIG_KIND[scheme] !== params.sig) {
    throw new TlsError(
      codes.TLS_HANDSHAKE,
      `cipher suite ${describeSuite(suite)} authenticates with ${params.sig}, but ` +
        `ServerKeyExchange is signed with ${describeSigScheme(scheme)}`,
      { cipherSuite: suite, scheme },
    );
  }
  await verifyHandshakeSignature({
    scheme,
    spki,
    signature: ske.signature,
    content: serverKeyExchangeContent(hello.clientRandom, sh.random, ske.signedParams),
  });

  // --- key exchange & client flight ----------------------------------------------------------
  const share = await generateKeyShare(ske.group, deps);
  const preMaster = await deriveSharedSecret(ske.group, share.privateKey, ske.publicKey);

  const clientFlight = [];
  if (certificateRequested) {
    const empty = handshakeMessage(HANDSHAKE_TYPE.certificate, vector(3, new Uint8Array(0)));
    clientFlight.push(empty);
    transcript.update(empty);
  }
  const cke = buildClientKeyExchange(share.keyExchange);
  clientFlight.push(cke);
  transcript.update(cke);
  await record.writeHandshake(clientFlight);

  const master = extendedMasterSecret
    ? await extendedMasterSecret12(hash, preMaster, await transcript.hash())
    : await masterSecret12(hash, preMaster, hello.clientRandom, sh.random);

  const kb = await keyBlock12(hash, master, hello.clientRandom, sh.random, {
    keyLen: params.keyLen,
    fixedIvLen: params.fixedIvLen,
  });

  await record.writeChangeCipherSpec();
  await record.setSendKeys({ cipher: suite, key: kb.clientWriteKey, iv: kb.clientWriteIv });
  const finished = buildFinished(
    await verifyData12(hash, master, 'client finished', await transcript.hash()),
  );
  transcript.update(finished);
  await record.writeHandshake([finished]);

  // --- server ChangeCipherSpec & Finished ----------------------------------------------------
  expectCcs(await record.nextHandshakeMessage());
  await record.setReceiveKeys({ cipher: suite, key: kb.serverWriteKey, iv: kb.serverWriteIv });

  const sf = expect12(await record.nextHandshakeMessage(), HANDSHAKE_TYPE.finished, 'server Finished');
  checkFinished(sf.body, await verifyData12(hash, master, 'server finished', await transcript.hash()));

  record.markHandshakeComplete();
  return createTlsSession(record, peer, {
    version: TLS12,
    cipherSuite: suite,
    group: ske.group,
    alpnProtocol: alpnProtocol ?? null,
    certificateRequested,
    extendedMasterSecret,
    hostname,
  });
}
