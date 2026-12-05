// Public certificate-trust entry point.
// verifyChain returns the parsed leaf or throws a typed error; disabling verification requires
// both `mode: 'none'` and `insecureAcceptAnyCertificate: true`.

import { CertificateError, ConfigError, codes } from '../errors.js';
import { fromBase64, timingSafeEqual } from '../util/bytes.js';
import { parseCertificate, decodePem } from './x509.js';
import { validatePath, anchorFromCertificate } from './path.js';
import { verifyOcspStaple } from './ocsp.js';
import { systemAnchors, provenance } from './roots.js';

export { parseCertificate, decodePem } from './x509.js';
export { validatePath, anchorFromCertificate } from './path.js';
export { verifyOcspStaple, parseOcspResponse } from './ocsp.js';
export { matchesIdentity } from './name.js';
export { systemAnchors, provenance as rootStoreProvenance } from './roots.js';

const MODES = ['system', 'anchors', 'pinned', 'none', 'custom'];
const REVOCATION_MODES = ['staple', 'require-staple'];
const TLS_FEATURE_STATUS_REQUEST = 5;

const invalid = (message) => new ConfigError(codes.CONFIG_INVALID, message);

function revocationPolicy(trust, mode) {
  const value = trust.revocation ?? 'staple';
  if (!REVOCATION_MODES.includes(value)) {
    throw invalid(
      `trust.revocation must be one of ${REVOCATION_MODES.map((m) => `'${m}'`).join(', ')} ` +
        `with mode '${mode}', got ${JSON.stringify(value)}. There is no value that ignores a ` +
        'revoked certificate.',
    );
  }
  return value;
}

async function checkRevocation({ ocspResponse, revocation, leaf, path, anchor, hostname, now }) {
  const mustStaple = leaf.tlsFeatures?.includes(TLS_FEATURE_STATUS_REQUEST) ?? false;
  if (ocspResponse == null) {
    if (revocation === 'require-staple' || mustStaple) {
      throw new CertificateError(
        codes.OCSP_REQUIRED,
        mustStaple
          ? `no OCSP response was stapled for "${hostname}" and the leaf certificate asserts ` +
            'OCSP Must-Staple (RFC 7633 TLS Feature status_request)'
          : `no OCSP response was stapled for "${hostname}" and trust.revocation is ` +
            "'require-staple'; without a staple this certificate's revocation status is unknown. " +
            'Either the server must enable OCSP stapling or this policy must be relaxed',
        { hostname, mustStaple },
      );
    }
    return;
  }
  const issuer = path.length > 1
    ? {
        subjectBytes: path[1].subject.bytes,
        spkiDer: path[1].spki.spkiDer,
        spki: path[1].spki,
        subjectText: path[1].subject.text,
      }
    : {
        subjectBytes: anchor.subjectBytes,
        spkiDer: anchor.spkiDer,
        spki: anchor.spki,
        subjectText: anchor.subjectText ?? '<anchor>',
      };
  await verifyOcspStaple({ staple: ocspResponse, leaf, issuer, now });
}

function forbidKeys(trust, mode, keys) {
  for (const key of keys) {
    if (trust[key] !== undefined) {
      throw invalid(
        `trust.${key} is not meaningful with mode '${mode}'; refusing a config that ` +
          'says two different things',
      );
    }
  }
}

/** @type {WeakMap<string[], { snapshot: string[], parsed: Uint8Array[] }>} */
const pinsCache = new WeakMap();

/** Decode `'sha256/BASE64'` pins into 32-byte arrays, caching per caller array. */
function parsePins(pins) {
  if (!Array.isArray(pins) || pins.length === 0) {
    throw invalid("trust.pins must be a non-empty array of 'sha256/BASE64' strings");
  }
  const cached = pinsCache.get(pins);
  if (cached && cached.snapshot.length === pins.length &&
      cached.snapshot.every((v, i) => v === pins[i])) {
    return cached.parsed;
  }
  const parsed = pins.map((p) => {
    if (typeof p !== 'string' || !p.startsWith('sha256/')) {
      throw invalid(`pin ${JSON.stringify(p)} must look like 'sha256/BASE64'`);
    }
    let out;
    try {
      out = fromBase64(p.slice('sha256/'.length));
    } catch {
      throw invalid(`pin "${p}" is not valid base64`);
    }
    if (out.byteLength !== 32) {
      throw invalid(`pin "${p}" decodes to ${out.byteLength} bytes; a SHA-256 pin must be 32`);
    }
    return out;
  });
  pinsCache.set(pins, { snapshot: [...pins], parsed });
  return parsed;
}

async function spkiSha256(cert) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', cert.spki.spkiDer));
}

const toPinString = (bytes) => `sha256/${btoa(String.fromCharCode(...bytes))}`;

async function checkPins(pins, certs, anchor) {
  const observed = [];
  for (const cert of certs) {
    const digest = await spkiSha256(cert);
    if (pins.some((p) => timingSafeEqual(p, digest))) return;
    observed.push(toPinString(digest));
  }
  if (anchor) {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', anchor.spkiDer));
    if (pins.some((p) => timingSafeEqual(p, digest))) return;
    observed.push(toPinString(digest));
  }
  throw new CertificateError(
    codes.CERT_PIN_MISMATCH,
    `no certificate in the chain matches any configured pin (observed: ${observed.join(', ')})`,
    { observed },
  );
}

/** @type {WeakMap<unknown[], { snapshot: unknown[], expanded: unknown[] }>} */
const expandedAnchorsCache = new WeakMap();

/** Expand PEM, DER, parsed certs, or anchor objects, caching per caller array. */
function expandAnchors(list) {
  if (!Array.isArray(list) || list.length === 0) {
    throw invalid('trust.anchors must be a non-empty array of PEM/DER certificates or anchors');
  }
  const cached = expandedAnchorsCache.get(list);
  if (cached && cached.snapshot.length === list.length &&
      cached.snapshot.every((v, i) => v === list[i])) {
    return cached.expanded;
  }
  const expanded = [];
  for (const entry of list) {
    if (typeof entry === 'string') {
      for (const der of decodePem(entry)) expanded.push(anchorFromCertificate(parseCertificate(der)));
    } else if (entry instanceof Uint8Array) {
      expanded.push(anchorFromCertificate(parseCertificate(entry)));
    } else {
      expanded.push(entry);
    }
  }
  expandedAnchorsCache.set(list, { snapshot: [...list], expanded });
  return expanded;
}

function requireSystemStore() {
  if (provenance.anchorCount === 0) {
    throw invalid(
      'the bundled root store is unpopulated; run `npm run roots:refresh` to generate ' +
        "it, or supply anchors explicitly with trust mode 'anchors'",
    );
  }
  return systemAnchors;
}

/**
 * A trust anchor as supplied by a caller: PEM text or raw DER.
 * @typedef {string | Uint8Array} AnchorInput
 */

/**
 * Revocation policy for verifying modes: `'staple'` tolerates missing staples (unless the leaf
 * asserts RFC 7633 Must-Staple) while verifying any staple present; `'require-staple'` requires
 * a valid staple on every handshake. Verified `revoked`/`unknown` verdicts are always fatal.
 * @typedef {'staple' | 'require-staple'} RevocationPolicy
 */

/**
 * Verify against the bundled CCADB root store. The default.
 * @typedef {{ mode?: 'system', revocation?: RevocationPolicy }} SystemTrust
 */

/**
 * Verify against exactly these anchors and nothing else.
 * @typedef {{ mode: 'anchors', anchors: AnchorInput[],
 *             revocation?: RevocationPolicy }} AnchorsTrust
 */

/**
 * Full path validation plus an SPKI SHA-256 pin match on the validated path or its anchor.
 * @typedef {{ mode: 'pinned', pins: string[], anchors?: AnchorInput[],
 *             revocation?: RevocationPolicy }} PinnedTrust
 */

/**
 * No path validation. Requires `insecureAcceptAnyCertificate: true`. Optional `pins` checks
 * pin-only trust against the leaf certificate's SPKI (never unverified chain certificates).
 * @typedef {{ mode: 'none', insecureAcceptAnyCertificate: true, pins?: string[] }} NoTrust
 */

/**
 * Caller-supplied policy callback. Returning accepts; throwing rejects.
 * @typedef {{ mode: 'custom',
 *             verify: (chain: ParsedCertificate[], hostname: string,
 *                      details?: { ocspResponse: Uint8Array | null })
 *               => void | Promise<void> }} CustomTrust
 */

/**
 * Discriminated trust policy union.
 * @typedef {SystemTrust | AnchorsTrust | PinnedTrust | NoTrust | CustomTrust} TrustConfig
 */

/**
 * A parsed certificate returned by `verifyChain`.
 * @typedef {object} ParsedCertificate
 * @property {Uint8Array} der the original bytes, never re-encoded
 * @property {Uint8Array} tbsBytes exact TBSCertificate slice the signature covers
 * @property {{ spkiDer: Uint8Array, algorithmOid: string, keyBytes: Uint8Array }} spki
 * @property {{ text: string }} subject
 * @property {{ text: string }} issuer
 * @property {number} notBefore epoch ms
 * @property {number} notAfter epoch ms
 * @property {{ dns: string[], ip: Uint8Array[], uri: string[], email: string[] }} subjectAltNames
 */

/**
 * Verify a TLS-delivered certificate chain for `hostname`.
 *
 * @param {object} opts
 * @param {Uint8Array[]} opts.chain DER certificates, leaf first
 * @param {string} opts.hostname identity from the request URL (DNS name or IP literal)
 * @param {TrustConfig} [opts.trust] verification policy (defaults to bundled roots)
 * @param {number} [opts.now] epoch ms
 * @param {Uint8Array | null} [opts.ocspResponse] stapled DER OCSPResponse, if present
 * @returns {Promise<ParsedCertificate>} parsed leaf certificate; every failure throws
 */
export async function verifyChain({
  chain, hostname, trust = { mode: 'system' }, now = Date.now(), ocspResponse = null,
}) {
  if (trust === null || typeof trust !== 'object') {
    throw invalid("trust must be an object like { mode: 'system' }");
  }
  const mode = trust.mode ?? 'system';
  if (!MODES.includes(mode)) {
    throw invalid(`unknown trust mode ${JSON.stringify(mode)}; expected one of ${MODES.join(', ')}`);
  }
  if (mode !== 'none' && trust.insecureAcceptAnyCertificate !== undefined) {
    throw invalid(`trust.insecureAcceptAnyCertificate is not meaningful with mode '${mode}'`);
  }
  if (!Array.isArray(chain) || chain.length === 0) {
    throw new CertificateError(codes.CERT_CHAIN_INCOMPLETE, 'the peer supplied no certificates');
  }

  if (mode === 'none') {
    if (trust.insecureAcceptAnyCertificate !== true) {
      throw invalid(
        "trust mode 'none' additionally requires insecureAcceptAnyCertificate: true; " +
          'refusing to disable certificate verification on a single flag',
      );
    }
    forbidKeys(trust, 'none', ['anchors', 'verify', 'revocation']);
    if (trust.pins !== undefined) {
      // Pin-only trust: check ONLY the leaf whose key authenticates the TLS handshake,
      // never unverified chain[1..] certificates an attacker could append.
      const pins = parsePins(trust.pins);
      const leaf = parseCertificate(chain[0]);
      await checkPins(pins, [leaf], null);
      return leaf;
    }
    try {
      return parseCertificate(chain[0]);
    } catch (cause) {
      throw new CertificateError(
        codes.CERT_PARSE,
        'the peer\'s leaf certificate could not be parsed, so its public key is unavailable and ' +
          'the handshake signature cannot be checked against anything. Verification is disabled ' +
          `(trust mode 'none'), which does not help here: ${cause?.message ?? cause}`,
        { mode: 'none', cause: cause?.message ?? String(cause) },
      );
    }
  }

  if (mode === 'custom') {
    forbidKeys(trust, 'custom', ['anchors', 'pins', 'revocation']);
    if (typeof trust.verify !== 'function') {
      throw invalid("trust mode 'custom' requires a verify(chain, hostname) function");
    }
    const parsed = chain.map((der) => parseCertificate(der));
    await trust.verify(parsed, hostname, { ocspResponse });
    return parsed[0];
  }

  let anchors;
  let pins = null;
  if (mode === 'system') {
    forbidKeys(trust, 'system', ['anchors', 'pins', 'verify']);
    anchors = requireSystemStore();
  } else if (mode === 'anchors') {
    forbidKeys(trust, 'anchors', ['pins', 'verify']);
    anchors = expandAnchors(trust.anchors);
  } else {
    forbidKeys(trust, 'pinned', ['verify']);
    pins = parsePins(trust.pins);
    anchors = trust.anchors !== undefined ? expandAnchors(trust.anchors) : requireSystemStore();
  }
  const revocation = revocationPolicy(trust, mode);

  const { leaf, path, anchor } = await validatePath({ chain, anchors, hostname, now });
  if (pins) await checkPins(pins, path, anchor);
  await checkRevocation({ ocspResponse, revocation, leaf, path, anchor, hostname, now });
  return leaf;
}
