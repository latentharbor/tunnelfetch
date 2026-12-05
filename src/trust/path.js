// RFC 5280 s6.1 certification path building and validation.
// Rebuilds the chain leaf-to-anchor via bounded DFS backtracking with memoized signature checks
// and isolate-level WebCrypto CryptoKey caching.

import { CertificateError, ConfigError, codes } from '../errors.js';
import { equal, latin1, toHex } from '../util/bytes.js';
import { SIG_SCHEME, SIG_SCHEME_PARAMS } from '../tls/constants.js';
import {
  OID, parseCertificate, parseNameConstraints, parseSubjectPublicKeyInfo, resolveSignatureScheme,
} from './x509.js';
import { ecdsaDerToRaw as derEcdsaToRaw } from './der.js';
import { matchesIdentity, dnsWithinSubtree, dnsExcludedBySubtree, ipWithinSubtree } from './name.js';

const MAX_CHAIN_LENGTH = 16;
const MAX_VERIFY_OPS = 24;
const MAX_KEY_CACHE = 256;

const constraintError = (message, detail) =>
  new CertificateError(codes.CERT_CONSTRAINT, message, detail);

// ------------------------------------------------------------------ anchors

/**
 * Normalised RFC 5280 s6.1.1 trust anchor (validity bounds recorded, not enforced).
 * @typedef {object} TrustAnchor
 * @property {Uint8Array} subjectBytes exact subject DN DER
 * @property {string} subjectText
 * @property {Uint8Array} spkiDer
 * @property {import('./x509.js').Spki} spki
 * @property {Uint8Array | null} subjectKeyIdentifier
 * @property {import('./x509.js').NameConstraints | null} nameConstraints
 * @property {number | null} pathLenConstraint
 * @property {ReadonlyArray<string> | null} extendedKeyUsage
 * @property {number | null} notBefore
 * @property {number | null} notAfter
 */

/**
 * Anchor record accepted by {@link validatePath}.
 * @typedef {object} AnchorRecord
 * @property {Uint8Array} subjectBytes
 * @property {Uint8Array} spkiDer
 * @property {import('./x509.js').Spki} [spki]
 * @property {string} [subjectText]
 * @property {Uint8Array | null} [subjectKeyIdentifier]
 * @property {import('./x509.js').NameConstraints | null} [nameConstraints]
 * @property {Uint8Array | null} [nameConstraintsBytes]
 * @property {number | null} [pathLenConstraint]
 * @property {ReadonlyArray<string> | null} [extendedKeyUsage]
 * @property {number | null} [notBefore]
 * @property {number | null} [notAfter]
 */

/** @typedef {Uint8Array | import('./x509.js').Certificate | AnchorRecord} AnchorLike */

/**
 * Indexed trust-anchor lookup used by path building.
 * @typedef {{ forIssuer: (subjectDn: Uint8Array) => AnchorLike[] | Promise<AnchorLike[]> }}
 *   AnchorSource
 */

/** @type {WeakMap<object, TrustAnchor>} */
const normalizedAnchorCache = new WeakMap();

/**
 * Strip a parsed certificate down to a normalised trust anchor.
 * @param {import('./x509.js').Certificate} cert
 * @returns {TrustAnchor}
 */
export function anchorFromCertificate(cert) {
  const anchor = Object.freeze({
    subjectBytes: cert.subject.bytes,
    subjectText: cert.subject.text,
    spkiDer: cert.spki.spkiDer,
    spki: cert.spki,
    subjectKeyIdentifier: cert.subjectKeyIdentifier,
    nameConstraints: cert.nameConstraints,
    pathLenConstraint: cert.basicConstraints.pathLenConstraint,
    extendedKeyUsage: cert.extendedKeyUsage,
    notBefore: cert.notBefore,
    notAfter: cert.notAfter,
  });
  normalizedAnchorCache.set(anchor, anchor);
  return anchor;
}

/**
 * Normalise DER, a parsed certificate, or an anchor record to a {@link TrustAnchor}.
 * @param {AnchorLike} a
 * @param {number} [index]
 * @returns {TrustAnchor}
 */
function normalizeAnchor(a, index) {
  if (a instanceof Uint8Array) return anchorFromCertificate(parseCertificate(a));
  if (a && typeof a === 'object') {
    const cached = normalizedAnchorCache.get(a);
    if (cached) return cached;
    if ('tbsBytes' in a && a.tbsBytes) {
      const anchor = anchorFromCertificate(/** @type {import('./x509.js').Certificate} */ (a));
      normalizedAnchorCache.set(a, anchor);
      return anchor;
    }
    if (a.subjectBytes instanceof Uint8Array && a.spkiDer instanceof Uint8Array) {
      const anchor = Object.freeze({
        subjectBytes: a.subjectBytes,
        subjectText: a.subjectText ?? '<anchor>',
        spkiDer: a.spkiDer,
        spki: a.spki ?? Object.freeze(parseSubjectPublicKeyInfo(a.spkiDer)),
        subjectKeyIdentifier: a.subjectKeyIdentifier ?? null,
        nameConstraints: a.nameConstraints ??
          (a.nameConstraintsBytes ? parseNameConstraints(a.nameConstraintsBytes) : null),
        pathLenConstraint: a.pathLenConstraint ?? null,
        extendedKeyUsage: a.extendedKeyUsage ?? null,
        notBefore: a.notBefore ?? null,
        notAfter: a.notAfter ?? null,
      });
      normalizedAnchorCache.set(a, anchor);
      normalizedAnchorCache.set(anchor, anchor);
      return anchor;
    }
  }
  throw new ConfigError(
    codes.CONFIG_INVALID,
    `trust anchor at index ${index} is neither DER, a parsed certificate, nor an anchor object`,
  );
}

/** @type {WeakMap<AnchorLike[], { snapshot: AnchorLike[], source: AnchorSource }>} */
const anchorSourceCache = new WeakMap();

function toAnchorSource(anchors) {
  if (anchors && typeof anchors.forIssuer === 'function') return anchors;
  if (!Array.isArray(anchors)) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      'anchors must be an array or an anchor source with forIssuer()',
    );
  }
  const cached = anchorSourceCache.get(anchors);
  if (cached && cached.snapshot.length === anchors.length &&
      cached.snapshot.every((v, i) => v === anchors[i])) {
    return cached.source;
  }
  const normalized = anchors.map(normalizeAnchor);
  const source = {
    forIssuer: (dnBytes) => normalized.filter((a) => equal(a.subjectBytes, dnBytes)),
  };
  anchorSourceCache.set(anchors, { snapshot: [...anchors], source });
  return source;
}

// ------------------------------------------------------------------ signature verification

const CURVE_TO_SCHEME = {
  [OID.secp256r1]: SIG_SCHEME.ecdsa_secp256r1_sha256,
  [OID.secp384r1]: SIG_SCHEME.ecdsa_secp384r1_sha384,
  [OID.secp521r1]: SIG_SCHEME.ecdsa_secp521r1_sha512,
};

/** @type {Map<string, CryptoKey>} */
const keyCache = new Map();

async function importVerifyKey(cacheKey, spkiDer, importParams) {
  let key = keyCache.get(cacheKey);
  if (key) {
    keyCache.delete(cacheKey);
    keyCache.set(cacheKey, key);
    return key;
  }
  key = await crypto.subtle.importKey('spki', spkiDer, importParams, false, ['verify']);
  if (keyCache.size >= MAX_KEY_CACHE) keyCache.delete(keyCache.keys().next().value);
  keyCache.set(cacheKey, key);
  return key;
}

function ecdsaDerToRaw(sig, orderLen, subject) {
  return derEcdsaToRaw(sig, orderLen, (why) =>
    new CertificateError(
      codes.CERT_SIGNATURE_INVALID,
      `ECDSA signature on "${subject}" is malformed: ${why}`,
      { subject },
    ));
}

/**
 * Verify `cert`'s signature over its original TBS bytes with the signer's public key.
 * Shared by certificate path validation and stapled OCSP verification.
 *
 * @param {{ tbsBytes: Uint8Array, signature: Uint8Array,
 *           signatureAlgorithm: import('./x509.js').AlgorithmId,
 *           subject: { text: string } }} cert
 * @param {Uint8Array} issuerSpkiDer
 * @param {string} issuerText
 * @param {import('./x509.js').Spki} [parsedIssuerSpki]
 * @returns {Promise<void>}
 */
export async function verifySignedObject(cert, issuerSpkiDer, issuerText, parsedIssuerSpki) {
  const scheme = resolveSignatureScheme(cert);
  const issuerSpki = parsedIssuerSpki ?? parseSubjectPublicKeyInfo(issuerSpkiDer);
  const mismatch = (why) =>
    new CertificateError(
      codes.CERT_SIGNATURE_INVALID,
      `signature on "${cert.subject.text}" (${scheme.name}) cannot be by issuer "${issuerText}": ${why}`,
      { subject: cert.subject.text, issuer: issuerText, scheme: scheme.name },
    );

  let importParams;
  let verifyParams;
  let algKey;
  let sigBytes = cert.signature;
  if (scheme.kind === 'ecdsa') {
    if (issuerSpki.algorithmOid !== OID.ecPublicKey) throw mismatch('issuer key is not an EC key');
    const schemeId = CURVE_TO_SCHEME[issuerSpki.curveOid];
    if (!schemeId) {
      throw new CertificateError(
        codes.CERT_SIGNATURE_UNSUPPORTED,
        `issuer "${issuerText}" uses EC curve ${issuerSpki.curveOid}, which is not supported`,
        { curveOid: issuerSpki.curveOid },
      );
    }
    const table = SIG_SCHEME_PARAMS[schemeId];
    importParams = table.import;
    verifyParams = { name: 'ECDSA', hash: scheme.hash };
    algKey = `EC:${issuerSpki.curveOid}`;
    sigBytes = ecdsaDerToRaw(cert.signature, table.curveOrderLen, cert.subject.text);
  } else if (scheme.kind === 'rsa-pkcs1') {
    // RFC 4055 s1.2: an RSASSA-PSS-restricted key must never validate PKCS#1 v1.5 signatures.
    if (issuerSpki.algorithmOid !== OID.rsaEncryption) {
      throw mismatch('issuer key is not an rsaEncryption key');
    }
    const table = SIG_SCHEME_PARAMS[scheme.scheme];
    importParams = table.import;
    verifyParams = table.verify;
    algKey = `RSA1:${scheme.scheme}`;
  } else if (scheme.kind === 'rsa-pss') {
    if (issuerSpki.algorithmOid !== OID.rsaEncryption && issuerSpki.algorithmOid !== OID.rsassaPss) {
      throw mismatch('issuer key is not an RSA key');
    }
    const table = SIG_SCHEME_PARAMS[scheme.scheme];
    importParams = table.import;
    verifyParams = table.verify;
    algKey = `RSAPSS:${scheme.scheme}`;
  } else if (scheme.kind === 'ed25519') {
    if (issuerSpki.algorithmOid !== OID.ed25519) throw mismatch('issuer key is not an Ed25519 key');
    importParams = SIG_SCHEME_PARAMS[SIG_SCHEME.ed25519].import;
    verifyParams = SIG_SCHEME_PARAMS[SIG_SCHEME.ed25519].verify;
    algKey = 'ED25519';
  } else {
    throw mismatch(`unhandled scheme kind ${scheme.kind}`);
  }

  let ok = false;
  try {
    const cacheKey = `${algKey}:${latin1(issuerSpkiDer)}`;
    const key = await importVerifyKey(cacheKey, issuerSpkiDer, importParams);
    ok = await crypto.subtle.verify(verifyParams, key, sigBytes, cert.tbsBytes);
  } catch (e) {
    throw mismatch(`WebCrypto refused the key or signature (${e?.message ?? e})`);
  }
  if (!ok) {
    throw new CertificateError(
      codes.CERT_SIGNATURE_INVALID,
      `signature on "${cert.subject.text}" by "${issuerText}" (${scheme.name}) did not verify`,
      { subject: cert.subject.text, issuer: issuerText, scheme: scheme.name },
    );
  }
}

// ------------------------------------------------------------------ path building

const kidCompatible = (childAki, parentSki) => !childAki || !parentSki || equal(childAki, parentSki);

const hasServerAuthEku = (eku) =>
  !eku || eku.includes(OID.serverAuth) || eku.includes(OID.anyExtendedKeyUsage);

function checkServerAuthEku(eku, role, subject) {
  if (!hasServerAuthEku(eku)) {
    throw constraintError(
      `${role} "${subject}" has an extendedKeyUsage (${eku.join(', ')}) ` +
        'that does not include serverAuth or anyExtendedKeyUsage',
      { subject, eku: [...eku] },
    );
  }
}

/**
 * Build a path leaf-to-anchor via bounded DFS backtracking with edge-verification memoization
 * and a shared asymmetric-crypto budget. Prefers healthy (time-valid, CA-capable) branches so
 * cross-signed chains recover from dead-end, expired, or untrusted roots.
 */
async function buildPath(certs, anchorSource, maxPathLength, now, budget) {
  /** @type {Map<object, Set<object>>} */
  const verifiedEdges = new Map();
  /** @type {Map<object, Map<object, Error>>} */
  const failedEdges = new Map();

  const verifyEdge = async (child, parent, spkiDer, spki, issuerText) => {
    if (verifiedEdges.get(child)?.has(parent)) return;
    const prev = failedEdges.get(child)?.get(parent);
    if (prev) throw prev;
    if (budget.count >= budget.max) {
      throw constraintError(
        `certification path exceeded maximum ${budget.max} signature verifications`,
        { maxVerifyOps: budget.max },
      );
    }
    budget.count++;
    try {
      await verifySignedObject(child, spkiDer, issuerText, spki);
      let set = verifiedEdges.get(child);
      if (!set) {
        set = new Set();
        verifiedEdges.set(child, set);
      }
      set.add(parent);
    } catch (e) {
      if (e.code === codes.CERT_SIGNATURE_INVALID) {
        let map = failedEdges.get(child);
        if (!map) {
          map = new Map();
          failedEdges.set(child, map);
        }
        map.set(parent, e);
      }
      throw e;
    }
  };

  const isHealthyIntermediate = (c) =>
    c.basicConstraints.present &&
    c.basicConstraints.ca &&
    (!c.keyUsage || c.keyUsage.keyCertSign) &&
    now >= c.notBefore &&
    now <= c.notAfter &&
    c.unknownCriticalExtensions.length === 0 &&
    hasServerAuthEku(c.extendedKeyUsage);

  let sigFailure = null;
  let depthExceeded = false;
  let untrustedRoot = null;
  let missingIssuer = null;
  let fallbackComplete = null;

  const used = new Set([0]);
  const path = [certs[0]];

  async function dfs(current, pathHealthy) {
    // 1) Trust anchors matching current.issuer (preferred at every step).
    const rawAnchors = anchorSource.forIssuer(current.issuer.bytes);
    const resolved = rawAnchors instanceof Promise ? await rawAnchors : rawAnchors;
    const anchorCandidates = [];
    for (let idx = 0; idx < resolved.length; idx++) {
      const a = normalizeAnchor(resolved[idx], idx);
      if (kidCompatible(current.authorityKeyIdentifier, a.subjectKeyIdentifier)) {
        anchorCandidates.push(a);
      }
    }
    if (anchorCandidates.length > 1) {
      anchorCandidates.sort(
        (a, b) => Number(hasServerAuthEku(b.extendedKeyUsage)) - Number(hasServerAuthEku(a.extendedKeyUsage)),
      );
    }
    for (const anchor of anchorCandidates) {
      try {
        await verifyEdge(current, anchor, anchor.spkiDer, anchor.spki, anchor.subjectText);
        const result = { path: [...path], anchor, verifiedEdges };
        if (pathHealthy && hasServerAuthEku(anchor.extendedKeyUsage)) return result;
        if (!fallbackComplete) fallbackComplete = result;
      } catch (e) {
        if (e.code !== codes.CERT_SIGNATURE_INVALID) throw e;
        if (!sigFailure) sigFailure = e;
      }
    }

    // 2) Supplied intermediate candidates.
    const candidates = [];
    for (let i = 0; i < certs.length; i++) {
      if (used.has(i)) continue;
      const c = certs[i];
      if (!equal(c.subject.bytes, current.issuer.bytes)) continue;
      if (!kidCompatible(current.authorityKeyIdentifier, c.subjectKeyIdentifier)) continue;
      if (equal(c.der, current.der)) continue;
      candidates.push(i);
    }

    if (candidates.length === 0) {
      if (anchorCandidates.length === 0) {
        if (current.isSelfIssued) {
          if (!untrustedRoot) untrustedRoot = current;
        } else if (!missingIssuer) {
          missingIssuer = current;
        }
      }
      return null;
    }

    if (path.length >= maxPathLength) {
      depthExceeded = true;
      return null;
    }

    if (candidates.length > 1) {
      candidates.sort(
        (a, b) => Number(isHealthyIntermediate(certs[b])) - Number(isHealthyIntermediate(certs[a])),
      );
    }

    for (const i of candidates) {
      const parent = certs[i];
      try {
        await verifyEdge(current, parent, parent.spki.spkiDer, parent.spki, parent.subject.text);
      } catch (e) {
        if (e.code !== codes.CERT_SIGNATURE_INVALID) throw e;
        if (!sigFailure) sigFailure = e;
        continue;
      }
      used.add(i);
      path.push(parent);
      const found = await dfs(parent, pathHealthy && isHealthyIntermediate(parent));
      path.pop();
      used.delete(i);
      if (found) return found;
    }
    return null;
  }

  const found = await dfs(certs[0], true);
  if (found) return found;
  if (fallbackComplete) return fallbackComplete;
  if (sigFailure) throw sigFailure;
  if (depthExceeded) {
    throw constraintError(
      `certification path exceeded ${maxPathLength} certificates without reaching a trust anchor`,
      { maxPathLength },
    );
  }
  if (untrustedRoot) {
    throw new CertificateError(
      codes.CERT_UNTRUSTED_ROOT,
      `certification path ends at self-signed "${untrustedRoot.subject.text}", which is not a trust anchor`,
      { subject: untrustedRoot.subject.text },
    );
  }
  const dead = missingIssuer ?? certs[0];
  throw new CertificateError(
    codes.CERT_CHAIN_INCOMPLETE,
    `no certificate for issuer "${dead.issuer.text}" of "${dead.subject.text}" was ` +
      'supplied, and no trust anchor has that subject',
    { subject: dead.subject.text, issuer: dead.issuer.text },
  );
}

// ------------------------------------------------------------------ name-constraint state

function makeConstraintState(anchor) {
  const state = {
    dnsPermittedLayers: [],
    ipPermittedLayers: [],
    dnsExcluded: [],
    ipExcluded: [],
  };
  if (anchor.nameConstraints) {
    addConstraints(state, anchor.nameConstraints, anchor.subjectText ?? '<anchor>', true);
  }
  return state;
}

function addConstraints(state, nc, by, critical) {
  const collect = (subtrees, which) => {
    const dns = [];
    const ip = [];
    for (const t of subtrees) {
      if (t.type === 'dns') dns.push(t.value);
      else if (t.type === 'ip') ip.push({ addr: t.addr, mask: t.mask });
      else if (critical) {
        throw constraintError(
          `"${by}" imposes a ${which} name constraint of an unsupported type in a critical ` +
            'nameConstraints extension; refusing to ignore it',
          { by, which },
        );
      }
    }
    return { dns, ip };
  };
  if (nc.permitted) {
    const { dns, ip } = collect(nc.permitted, 'permitted');
    if (dns.length) state.dnsPermittedLayers.push({ bases: dns, by });
    if (ip.length) state.ipPermittedLayers.push({ bases: ip, by });
  }
  if (nc.excluded) {
    const { dns, ip } = collect(nc.excluded, 'excluded');
    for (const base of dns) state.dnsExcluded.push({ base, by });
    for (const e of ip) state.ipExcluded.push({ ...e, by });
  }
}

function checkConstraints(state, cert) {
  const subject = cert.subject.text;
  for (const name of cert.subjectAltNames.dns) {
    for (const layer of state.dnsPermittedLayers) {
      if (!layer.bases.some((b) => dnsWithinSubtree(name, b))) {
        throw constraintError(
          `dNSName "${name}" of "${subject}" is outside the permitted subtrees imposed by ` +
            `"${layer.by}" (permitted: ${layer.bases.join(', ')})`,
          { name, subject, by: layer.by },
        );
      }
    }
    for (const ex of state.dnsExcluded) {
      if (dnsExcludedBySubtree(name, ex.base)) {
        throw constraintError(
          `dNSName "${name}" of "${subject}" is inside the subtree "${ex.base}" excluded by "${ex.by}"`,
          { name, subject, by: ex.by },
        );
      }
    }
  }
  for (const ip of cert.subjectAltNames.ip) {
    const shown = toHex(ip);
    for (const layer of state.ipPermittedLayers) {
      if (!layer.bases.some((b) => ipWithinSubtree(ip, b.addr, b.mask))) {
        throw constraintError(
          `iPAddress ${shown} of "${subject}" is outside the permitted subtrees imposed by "${layer.by}"`,
          { subject, by: layer.by },
        );
      }
    }
    for (const ex of state.ipExcluded) {
      if (ipWithinSubtree(ip, ex.addr, ex.mask)) {
        throw constraintError(
          `iPAddress ${shown} of "${subject}" is inside a subtree excluded by "${ex.by}"`,
          { subject, by: ex.by },
        );
      }
    }
  }
}

// ------------------------------------------------------------------ validation

/**
 * Build and validate a certification path. Throws a typed CertificateError on any failure.
 *
 * @param {object} opts
 * @param {Array<Uint8Array | import('./x509.js').Certificate>} opts.chain DER or parsed certs, leaf first
 * @param {AnchorLike[] | AnchorSource} opts.anchors trust anchors, or an indexed anchor source
 * @param {string | null} [opts.hostname] identity to require of the leaf; omit to skip
 * @param {number} [opts.now] epoch ms
 * @param {number} [opts.maxPathLength] cap on path certificates (default 10)
 * @returns {Promise<{ leaf: import('./x509.js').Certificate,
 *   path: import('./x509.js').Certificate[], anchor: TrustAnchor }>}
 */
export async function validatePath({
  chain, anchors, hostname = null, now = Date.now(), maxPathLength = 10,
}) {
  if (!Array.isArray(chain) || chain.length === 0) {
    throw new CertificateError(codes.CERT_CHAIN_INCOMPLETE, 'the peer supplied no certificates');
  }
  if (chain.length > MAX_CHAIN_LENGTH) {
    throw constraintError(
      `certificate chain length ${chain.length} exceeds maximum ${MAX_CHAIN_LENGTH}`,
      { length: chain.length, maxChainLength: MAX_CHAIN_LENGTH },
    );
  }
  const certs = chain.map((c, i) => {
    if (c instanceof Uint8Array) return parseCertificate(c);
    if (c && c.tbsBytes) return c;
    throw new ConfigError(codes.CONFIG_INVALID, `chain[${i}] is neither DER nor a parsed certificate`);
  });
  const anchorSource = toAnchorSource(anchors);
  const budget = { count: 0, max: MAX_VERIFY_OPS };
  const { path, anchor, verifiedEdges } = await buildPath(certs, anchorSource, maxPathLength, now, budget);

  checkServerAuthEku(anchor.extendedKeyUsage, 'trust anchor', anchor.subjectText);

  const state = makeConstraintState(anchor);
  let pathLenRemaining = anchor.pathLenConstraint !== null && anchor.pathLenConstraint < maxPathLength
    ? { value: anchor.pathLenConstraint, limit: anchor.pathLenConstraint, by: anchor.subjectText }
    : { value: maxPathLength, limit: maxPathLength, by: null };

  // Process top-down from the certificate below the anchor to the leaf (RFC 5280 s6.1.3/6.1.4).
  for (let j = path.length - 1; j >= 0; j--) {
    const cert = path[j];
    const isLeaf = j === 0;
    const subject = cert.subject.text;

    if (cert.unknownCriticalExtensions.length > 0) {
      throw constraintError(
        `certificate "${subject}" carries unrecognised critical extension(s) ` +
          `${cert.unknownCriticalExtensions.join(', ')}; RFC 5280 s6.1 requires rejection`,
        { subject, oids: [...cert.unknownCriticalExtensions] },
      );
    }

    const parent = j === path.length - 1 ? null : path[j + 1];
    const parentObj = parent ?? anchor;
    if (!verifiedEdges.get(cert)?.has(parentObj)) {
      if (budget.count >= budget.max) {
        throw constraintError(
          `certification path exceeded maximum ${budget.max} signature verifications`,
          { maxVerifyOps: budget.max },
        );
      }
      budget.count++;
      await verifySignedObject(
        cert,
        parent ? parent.spki.spkiDer : anchor.spkiDer,
        parent ? parent.subject.text : anchor.subjectText,
        parent ? parent.spki : anchor.spki,
      );
    }

    if (now < cert.notBefore) {
      throw new CertificateError(
        codes.CERT_NOT_YET_VALID,
        `certificate "${subject}" is not valid until ${new Date(cert.notBefore).toISOString()} ` +
          `(now ${new Date(now).toISOString()})`,
        { subject, notBefore: cert.notBefore, now },
      );
    }
    if (now > cert.notAfter) {
      throw new CertificateError(
        codes.CERT_EXPIRED,
        `certificate "${subject}" expired ${new Date(cert.notAfter).toISOString()} ` +
          `(now ${new Date(now).toISOString()})`,
        { subject, notAfter: cert.notAfter, now },
      );
    }

    if (isLeaf || !cert.isSelfIssued) checkConstraints(state, cert);

    if (!isLeaf) {
      if (!cert.basicConstraints.present || !cert.basicConstraints.ca) {
        throw constraintError(
          `certificate "${subject}" signed others but ` +
            (cert.basicConstraints.present
              ? 'its basicConstraints do not assert cA'
              : 'has no basicConstraints extension'),
          { subject },
        );
      }
      if (cert.keyUsage && !cert.keyUsage.keyCertSign) {
        throw constraintError(
          `certificate "${subject}" signed others but its keyUsage lacks keyCertSign`,
          { subject },
        );
      }
      if (!cert.isSelfIssued) {
        if (pathLenRemaining.value <= 0) {
          throw constraintError(
            `pathLenConstraint ${pathLenRemaining.limit} imposed by "${pathLenRemaining.by}" ` +
              `does not allow "${subject}" to appear as a further intermediate`,
            { subject, by: pathLenRemaining.by },
          );
        }
        pathLenRemaining = { ...pathLenRemaining, value: pathLenRemaining.value - 1 };
      }
      const pl = cert.basicConstraints.pathLenConstraint;
      if (pl !== null && pl < pathLenRemaining.value) {
        pathLenRemaining = { value: pl, limit: pl, by: subject };
      }
      if (cert.nameConstraints) {
        addConstraints(
          state,
          cert.nameConstraints,
          subject,
          cert.extensions.get(OID.nameConstraints)?.critical ?? false,
        );
      }
      checkServerAuthEku(cert.extendedKeyUsage, 'intermediate', subject);
    } else {
      checkServerAuthEku(cert.extendedKeyUsage, 'certificate', subject);
      if (cert.keyUsage && !cert.keyUsage.digitalSignature) {
        throw constraintError(
          `certificate "${subject}" has a keyUsage without digitalSignature, which every ` +
            'supported key exchange requires',
          { subject },
        );
      }
      if (hostname !== null) matchesIdentity(cert, hostname);
    }
  }

  return { leaf: path[0], path, anchor };
}
