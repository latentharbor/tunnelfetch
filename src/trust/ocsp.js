// Stapled OCSP response parser and verifier (RFC 6960) over the strict DER reader.
// Every staple arrives from the peer being authenticated and is trusted only after matching the
// validated CertID, authenticating the signer (issuing CA or RFC 6960 s4.2.2.2 delegated
// responder), verifying the signature over original tbsResponseData bytes, and checking freshness.

import { CertificateError, codes } from '../errors.js';
import { equal, fromHex, toHex } from '../util/bytes.js';
import {
  TAG, CLS, readAllSequence, readExplicit, readExtensions, children, content, element, expectTlv,
  readInteger, readOid, readBitString, readGeneralizedTime, parseError, tagName,
} from './der.js';
import {
  OID, parseAlgorithmIdentifier, parseCertificate, parseSubjectPublicKeyInfo,
} from './x509.js';
import { verifySignedObject } from './path.js';

const CLOCK_SKEW_MS = 5 * 60 * 1000;
const MAX_AGE_WITHOUT_NEXT_UPDATE_MS = 10 * 24 * 3600 * 1000;
const MAX_OCSP_LIFETIME_MS = 14 * 24 * 3600 * 1000;
const MAX_OCSP_CERTS = 8;

const RESPONSE_STATUS_NAME = {
  0: 'successful',
  1: 'malformedRequest',
  2: 'internalError',
  3: 'tryLater',
  5: 'sigRequired',
  6: 'unauthorized',
};

const CRL_REASON_NAME = {
  0: 'unspecified',
  1: 'keyCompromise',
  2: 'cACompromise',
  3: 'affiliationChanged',
  4: 'superseded',
  5: 'cessationOfOperation',
  6: 'certificateHold',
  8: 'removeFromCRL',
  9: 'privilegeWithdrawn',
  10: 'aACompromise',
};

// CertID hash algorithms: SHA-1 is accepted here (RFC 5019 mandates it for OCSP CertID lookup
// keys; security rests on the CA's signature over ResponseData, not CertID collision resistance).
const CERTID_HASH = {
  [OID.sha1]: { name: 'SHA-1', length: 20 },
  [OID.sha256]: { name: 'SHA-256', length: 32 },
  [OID.sha384]: { name: 'SHA-384', length: 48 },
  [OID.sha512]: { name: 'SHA-512', length: 64 },
};

const iso = (ms) => new Date(ms).toISOString();
const ocspError = (code, message, detail) => new CertificateError(code, message, detail);

function readEnumerated(bytes, tlv, what) {
  expectTlv(tlv, { tag: TAG.ENUMERATED, constructed: false }, what);
  const c = content(bytes, tlv);
  if (c.byteLength !== 1 || c[0] > 0x7f) {
    throw parseError(tlv.start, `${what} must be a single byte in 0..127`);
  }
  return c[0];
}

function requireNullOrAbsentParams(algo, what) {
  const p = algo.paramsTlv;
  if (p === null) return;
  if (p.cls === CLS.UNIVERSAL && p.tag === TAG.NULL && !p.constructed &&
      p.contentStart === p.contentEnd) {
    return;
  }
  throw parseError(p.start, `${what} parameters must be NULL or absent`);
}

function checkExtensions(bytes, wrapper, recognized, what) {
  for (const { oid, critical } of readExtensions(bytes, wrapper, what)) {
    if (critical && !recognized.has(oid)) {
      throw ocspError(
        codes.OCSP_PARSE,
        `stapled OCSP response carries unrecognized critical extension ${oid} in ${what}; ` +
          'RFC 6960 s4.4 requires rejection rather than a guess at its meaning',
        { oid, where: what },
      );
    }
  }
}

const RECOGNIZED_RESPONSE_EXTENSIONS = new Set([OID.ocspNonce]);
const RECOGNIZED_SINGLE_EXTENSIONS = new Set();

/**
 * CertID (RFC 6960 s4.1.1).
 * @typedef {object} OcspCertId
 * @property {string} hashOid
 * @property {Uint8Array} issuerNameHash
 * @property {Uint8Array} issuerKeyHash
 * @property {Uint8Array} serialBytes minimal DER INTEGER content bytes
 */

/**
 * One parsed SingleResponse. Times are epoch ms.
 * @typedef {object} OcspSingleResponse
 * @property {OcspCertId} certId
 * @property {{ kind: 'good' } | { kind: 'unknown' }
 *   | { kind: 'revoked', revocationTime: number, reason: number | null }} status
 * @property {number} thisUpdate
 * @property {number | null} nextUpdate
 */

/**
 * Parsed BasicOCSPResponse. `tbsBytes` is the exact original ResponseData slice.
 * @typedef {object} OcspBasicResponse
 * @property {Uint8Array} tbsBytes
 * @property {import('./x509.js').AlgorithmId} signatureAlgorithm
 * @property {Uint8Array} signature
 * @property {{ kind: 'name', nameBytes: Uint8Array } | { kind: 'key', keyHash: Uint8Array }} responderId
 * @property {number} producedAt epoch ms
 * @property {OcspSingleResponse[]} singles
 * @property {import('./x509.js').Certificate[]} certs
 */

/**
 * @typedef {object} OcspResponse
 * @property {number} responseStatus
 * @property {string} responseStatusName
 * @property {OcspBasicResponse | null} basic null iff responseStatus !== 0
 */

function parseCertId(bytes, tlv) {
  expectTlv(tlv, { tag: TAG.SEQUENCE, constructed: true }, 'CertID');
  const kids = children(bytes, tlv, 'CertID');
  if (kids.length !== 4) {
    throw parseError(
      tlv.start,
      'CertID must be { hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber }',
    );
  }
  const algo = parseAlgorithmIdentifier(bytes, kids[0], 'CertID hashAlgorithm');
  requireNullOrAbsentParams(algo, 'CertID hashAlgorithm');
  expectTlv(kids[1], { tag: TAG.OCTET_STRING, constructed: false }, 'issuerNameHash');
  expectTlv(kids[2], { tag: TAG.OCTET_STRING, constructed: false }, 'issuerKeyHash');
  const serial = readInteger(bytes, kids[3], 'CertID serialNumber');
  return {
    hashOid: algo.oid,
    issuerNameHash: content(bytes, kids[1]),
    issuerKeyHash: content(bytes, kids[2]),
    serialBytes: serial.bytes,
  };
}

function parseCertStatus(bytes, tlv) {
  if (tlv.cls !== CLS.CONTEXT) {
    throw parseError(
      tlv.start,
      `expected a context-tagged CertStatus, got ${tagName(tlv.cls, tlv.tag)}`,
    );
  }
  switch (tlv.tag) {
    case 0: // good [0] IMPLICIT NULL
    case 2: { // unknown [2] IMPLICIT UnknownInfo (NULL)
      if (tlv.constructed || tlv.contentStart !== tlv.contentEnd) {
        throw parseError(tlv.start, `CertStatus [${tlv.tag}] must be an empty primitive (NULL)`);
      }
      return tlv.tag === 0 ? { kind: 'good' } : { kind: 'unknown' };
    }
    case 1: { // revoked [1] IMPLICIT RevokedInfo
      if (!tlv.constructed) throw parseError(tlv.start, 'RevokedInfo must be constructed');
      const kids = children(bytes, tlv, 'RevokedInfo');
      if (kids.length < 1 || kids.length > 2) {
        throw parseError(tlv.start, 'RevokedInfo must be { revocationTime, revocationReason? }');
      }
      const revocationTime = readGeneralizedTime(bytes, kids[0], 'revocationTime');
      let reason = null;
      if (kids.length === 2) {
        const wrap = kids[1];
        if (wrap.cls !== CLS.CONTEXT || wrap.tag !== 0) {
          throw parseError(wrap.start, 'revocationReason must be [0] EXPLICIT CRLReason');
        }
        reason = readEnumerated(bytes, readExplicit(bytes, wrap, 'revocationReason'), 'CRLReason');
      }
      return { kind: 'revoked', revocationTime, reason };
    }
    default:
      throw parseError(tlv.start, `unknown CertStatus tag [${tlv.tag}]`);
  }
}

function parseSingleResponse(bytes, tlv) {
  expectTlv(tlv, { tag: TAG.SEQUENCE, constructed: true }, 'SingleResponse');
  const kids = children(bytes, tlv, 'SingleResponse');
  let i = 0;
  const next = (what) => {
    if (i >= kids.length) throw parseError(tlv.end, `SingleResponse ends before ${what}`);
    return kids[i++];
  };
  const certId = parseCertId(bytes, next('certID'));
  const status = parseCertStatus(bytes, next('certStatus'));
  const thisUpdate = readGeneralizedTime(bytes, next('thisUpdate'), 'thisUpdate');
  let nextUpdate = null;
  if (i < kids.length && kids[i].cls === CLS.CONTEXT && kids[i].tag === 0) {
    const wrap = kids[i++];
    nextUpdate = readGeneralizedTime(bytes, readExplicit(bytes, wrap, 'nextUpdate'), 'nextUpdate');
    if (nextUpdate < thisUpdate) {
      throw parseError(
        wrap.start,
        `nextUpdate ${iso(nextUpdate)} precedes thisUpdate ${iso(thisUpdate)}`,
      );
    }
  }
  if (i < kids.length && kids[i].cls === CLS.CONTEXT && kids[i].tag === 1) {
    checkExtensions(bytes, kids[i++], RECOGNIZED_SINGLE_EXTENSIONS, 'singleExtensions');
  }
  if (i !== kids.length) throw parseError(kids[i].start, 'unexpected trailing SingleResponse field');
  return { certId, status, thisUpdate, nextUpdate };
}

function parseResponseData(bytes, tlv) {
  expectTlv(tlv, { tag: TAG.SEQUENCE, constructed: true }, 'ResponseData');
  const kids = children(bytes, tlv, 'ResponseData');
  let i = 0;
  const next = (what) => {
    if (i >= kids.length) throw parseError(tlv.end, `ResponseData ends before ${what}`);
    return kids[i++];
  };
  if (i < kids.length && kids[i].cls === CLS.CONTEXT && kids[i].tag === 0) {
    const inner = readExplicit(bytes, next('version'), 'version');
    const { value, negative } = readInteger(bytes, inner, 'ResponseData version');
    if (!negative && value === 0) {
      throw parseError(inner.start, 'ResponseData version v1 must be omitted (DEFAULT) in DER');
    }
    throw parseError(
      inner.start,
      `unsupported ResponseData version ${negative ? 'negative' : value}; only v1 is defined`,
    );
  }
  const ridTlv = next('responderID');
  let responderId;
  if (ridTlv.cls === CLS.CONTEXT && ridTlv.tag === 1) {
    const inner = readExplicit(bytes, ridTlv, 'responderID');
    expectTlv(inner, { tag: TAG.SEQUENCE, constructed: true }, 'ResponderID byName');
    responderId = { kind: 'name', nameBytes: element(bytes, inner) };
  } else if (ridTlv.cls === CLS.CONTEXT && ridTlv.tag === 2) {
    const inner = readExplicit(bytes, ridTlv, 'responderID');
    expectTlv(inner, { tag: TAG.OCTET_STRING, constructed: false }, 'ResponderID byKey');
    const keyHash = content(bytes, inner);
    if (keyHash.byteLength !== 20) {
      throw parseError(
        inner.start,
        `ResponderID byKey must be a 20-byte SHA-1 KeyHash, got ${keyHash.byteLength}`,
      );
    }
    responderId = { kind: 'key', keyHash };
  } else {
    throw parseError(
      ridTlv.start,
      `responderID must be [1] byName or [2] byKey, got ${tagName(ridTlv.cls, ridTlv.tag)}`,
    );
  }
  const producedAt = readGeneralizedTime(bytes, next('producedAt'), 'producedAt');
  const listTlv = next('responses');
  expectTlv(listTlv, { tag: TAG.SEQUENCE, constructed: true }, 'responses');
  const singles = children(bytes, listTlv, 'responses').map((s) => parseSingleResponse(bytes, s));
  if (i < kids.length && kids[i].cls === CLS.CONTEXT && kids[i].tag === 1) {
    checkExtensions(bytes, kids[i++], RECOGNIZED_RESPONSE_EXTENSIONS, 'responseExtensions');
  }
  if (i !== kids.length) throw parseError(kids[i].start, 'unexpected trailing ResponseData field');
  return { responderId, producedAt, singles };
}

function parseBasicResponse(bytes) {
  const outer = readAllSequence(bytes, 'BasicOCSPResponse');
  const kids = children(bytes, outer, 'BasicOCSPResponse');
  if (kids.length < 3 || kids.length > 4) {
    throw parseError(
      outer.start,
      'BasicOCSPResponse must be { tbsResponseData, signatureAlgorithm, signature, certs? }',
    );
  }
  const tbsTlv = expectTlv(kids[0], { tag: TAG.SEQUENCE, constructed: true }, 'tbsResponseData');
  const { responderId, producedAt, singles } = parseResponseData(bytes, tbsTlv);
  const signatureAlgorithm = parseAlgorithmIdentifier(bytes, kids[1], 'OCSP signatureAlgorithm');
  const { unusedBits, bytes: signature } = readBitString(bytes, kids[2], 'OCSP signature');
  if (unusedBits !== 0) {
    throw parseError(kids[2].start, `OCSP signature has ${unusedBits} unused bits`);
  }
  const certs = [];
  if (kids.length === 4) {
    const wrap = kids[3];
    if (wrap.cls !== CLS.CONTEXT || wrap.tag !== 0) {
      throw parseError(wrap.start, 'BasicOCSPResponse certs must be [0] EXPLICIT');
    }
    const inner = readExplicit(bytes, wrap, 'certs');
    expectTlv(inner, { tag: TAG.SEQUENCE, constructed: true }, 'certs');
    const certTlvs = children(bytes, inner, 'certs');
    if (certTlvs.length > MAX_OCSP_CERTS) {
      throw parseError(
        inner.start,
        `BasicOCSPResponse.certs carries ${certTlvs.length} certificates, exceeding maximum ${MAX_OCSP_CERTS}`,
      );
    }
    for (let index = 0; index < certTlvs.length; index++) {
      try {
        certs.push(parseCertificate(element(bytes, certTlvs[index])));
      } catch (e) {
        throw new CertificateError(
          codes.CERT_PARSE,
          `attached certificate ${index} in BasicOCSPResponse.certs does not parse: ${e?.message ?? e}`,
          { index },
        );
      }
    }
  }
  return {
    tbsBytes: element(bytes, tbsTlv),
    signatureAlgorithm,
    signature,
    responderId,
    producedAt,
    singles,
    certs,
  };
}

/**
 * Parse a DER OCSPResponse (RFC 6960 s4.2.1). Throws OCSP_PARSE on malformed DER.
 * @param {Uint8Array} der
 * @returns {OcspResponse}
 */
export function parseOcspResponse(der) {
  try {
    if (!(der instanceof Uint8Array)) {
      throw parseError(0, 'OCSP response must be a Uint8Array of DER');
    }
    const outer = readAllSequence(der, 'OCSPResponse');
    const kids = children(der, outer, 'OCSPResponse');
    if (kids.length < 1 || kids.length > 2) {
      throw parseError(outer.start, 'OCSPResponse must be { responseStatus, responseBytes? }');
    }
    const responseStatus = readEnumerated(der, kids[0], 'responseStatus');
    const responseStatusName = RESPONSE_STATUS_NAME[responseStatus] ?? 'unknown status';
    if (responseStatus !== 0) {
      if (kids.length !== 1) {
        throw parseError(
          kids[1].start,
          `OCSPResponse with responseStatus ${responseStatusName}(${responseStatus}) must not carry responseBytes`,
        );
      }
      return { responseStatus, responseStatusName, basic: null };
    }
    if (kids.length !== 2) {
      throw parseError(outer.start, 'successful OCSPResponse is missing responseBytes');
    }
    const wrap = kids[1];
    if (wrap.cls !== CLS.CONTEXT || wrap.tag !== 0) {
      throw parseError(wrap.start, 'responseBytes must be [0] EXPLICIT');
    }
    const inner = readExplicit(der, wrap, 'responseBytes');
    expectTlv(inner, { tag: TAG.SEQUENCE, constructed: true }, 'ResponseBytes');
    const [typeTlv, respTlv, ...extra] = children(der, inner, 'ResponseBytes');
    if (!typeTlv || !respTlv || extra.length) {
      throw parseError(inner.start, 'ResponseBytes must be { responseType, response }');
    }
    const responseType = readOid(der, typeTlv, 'responseType');
    if (responseType !== OID.ocspBasic) {
      throw parseError(
        typeTlv.start,
        `responseType ${responseType} is not id-pkix-ocsp-basic (${OID.ocspBasic}); no other ` +
          'response type is defined for stapling',
      );
    }
    expectTlv(respTlv, { tag: TAG.OCTET_STRING, constructed: false }, 'response');
    const basic = parseBasicResponse(content(der, respTlv));
    return { responseStatus, responseStatusName, basic };
  } catch (e) {
    if (e instanceof CertificateError && e.code === codes.CERT_PARSE) {
      throw ocspError(codes.OCSP_PARSE, `stapled OCSP response is malformed: ${e.message}`, e.detail);
    }
    throw e;
  }
}

/**
 * Validated issuer of the certificate under check.
 * @typedef {object} OcspIssuer
 * @property {Uint8Array} subjectBytes exact subject Name DER
 * @property {Uint8Array} spkiDer SubjectPublicKeyInfo DER
 * @property {import('./x509.js').Spki} [spki] pre-parsed SPKI
 * @property {string} subjectText
 */

/**
 * Verified `good` staple metadata. Any other outcome throws.
 * @typedef {object} OcspVerdict
 * @property {'good'} status
 * @property {number} producedAt epoch ms
 * @property {number} thisUpdate epoch ms
 * @property {number | null} nextUpdate epoch ms
 * @property {boolean} delegated
 */

const describeResponderId = (rid) =>
  rid.kind === 'name'
    ? `responder name ${toHex(rid.nameBytes).slice(0, 40)}…`
    : `responder key hash ${toHex(rid.keyHash)}`;

async function verifyDelegatedResponder(responder, issuer, issuerSpki, basic, now, serialHex) {
  const subject = responder.subject.text;
  if (!equal(responder.issuer.bytes, issuer.subjectBytes)) {
    throw ocspError(
      codes.OCSP_UNVERIFIED,
      `OCSP responder certificate "${subject}" was issued by "${responder.issuer.text}", not ` +
        `by "${issuer.subjectText}" which issued the certificate being checked; RFC 6960 ` +
        's4.2.2.2 requires direct issuance',
      { responder: subject },
    );
  }
  if (!responder.extendedKeyUsage || !responder.extendedKeyUsage.includes(OID.ocspSigning)) {
    throw ocspError(
      codes.OCSP_UNVERIFIED,
      `OCSP responder certificate "${subject}" does not carry the id-kp-OCSPSigning extended ` +
        `key usage (has: ${responder.extendedKeyUsage?.join(', ') ?? 'no EKU'})`,
      { responder: subject, eku: responder.extendedKeyUsage ? [...responder.extendedKeyUsage] : null },
    );
  }
  if (now < responder.notBefore || now > responder.notAfter) {
    throw ocspError(
      codes.OCSP_UNVERIFIED,
      `OCSP responder certificate "${subject}" is not valid at ${iso(now)} ` +
        `(validity ${iso(responder.notBefore)} .. ${iso(responder.notAfter)})`,
      { responder: subject, notBefore: responder.notBefore, notAfter: responder.notAfter },
    );
  }
  if (basic.producedAt < responder.notBefore || basic.producedAt > responder.notAfter) {
    throw ocspError(
      codes.OCSP_UNVERIFIED,
      `OCSP response producedAt ${iso(basic.producedAt)} is outside responder certificate ` +
        `"${subject}" validity (${iso(responder.notBefore)} .. ${iso(responder.notAfter)})`,
      { responder: subject, producedAt: basic.producedAt },
    );
  }
  if (responder.keyUsage && !responder.keyUsage.digitalSignature) {
    throw ocspError(
      codes.OCSP_UNVERIFIED,
      `OCSP responder certificate "${subject}" has a keyUsage without digitalSignature`,
      { responder: subject },
    );
  }
  const unknownCritical = responder.unknownCriticalExtensions.filter((o) => o !== OID.ocspNocheck);
  if (unknownCritical.length > 0) {
    throw ocspError(
      codes.OCSP_UNVERIFIED,
      `OCSP responder certificate "${subject}" carries unrecognized critical extension(s) ` +
        `${unknownCritical.join(', ')}`,
      { responder: subject, oids: unknownCritical },
    );
  }
  try {
    await verifySignedObject(responder, issuer.spkiDer, issuer.subjectText, issuerSpki);
  } catch (e) {
    throw ocspError(
      codes.OCSP_UNVERIFIED,
      `OCSP responder certificate "${subject}" does not verify under the CA key: ${e?.message ?? e}`,
      { responder: subject, cause: e?.code },
    );
  }
  try {
    await verifySignedObject(
      {
        tbsBytes: basic.tbsBytes,
        signature: basic.signature,
        signatureAlgorithm: basic.signatureAlgorithm,
        subject: { text: 'the stapled OCSP response' },
      },
      responder.spki.spkiDer,
      `${subject} (delegated OCSP responder)`,
      responder.spki,
    );
  } catch (e) {
    throw ocspError(
      codes.OCSP_UNVERIFIED,
      `stapled OCSP response for serial 0x${serialHex} cannot be trusted: ${e?.message ?? e}`,
      { serial: serialHex, cause: e?.code },
    );
  }
}

/**
 * Verify a stapled OCSP response against the validated leaf and its issuer.
 * @param {object} args
 * @param {Uint8Array} args.staple DER OCSPResponse
 * @param {import('./x509.js').Certificate} args.leaf validated leaf certificate
 * @param {OcspIssuer} args.issuer validated issuer of `leaf`
 * @param {number} args.now epoch ms
 * @returns {Promise<OcspVerdict>}
 */
export async function verifyOcspStaple({ staple, leaf, issuer, now }) {
  const parsed = parseOcspResponse(staple);
  const serialHex = leaf.serialNumber;
  if (parsed.responseStatus !== 0) {
    throw ocspError(
      codes.OCSP_UNVERIFIED,
      `stapled OCSPResponse has responseStatus ${parsed.responseStatusName}` +
        `(${parsed.responseStatus}); only successful(0) carries a signed certificate status, so ` +
        `it cannot vouch for serial 0x${serialHex}`,
      { responseStatus: parsed.responseStatus, serial: serialHex },
    );
  }
  const basic = /** @type {OcspBasicResponse} */ (parsed.basic);

  // 1. Match ALL SingleResponses covering `leaf` under `issuer`; never stop at the first match
  //    and do not abort on an unsupported hash OID in an unrelated SingleResponse.
  const issuerSpki = issuer.spki ?? parseSubjectPublicKeyInfo(issuer.spkiDer);
  const issuerKeyBytes = issuerSpki.keyBytes;
  const leafSerialBytes = leaf.serialBytes ?? fromHex(serialHex);

  /** @type {Map<string, { nameHash: Uint8Array, keyHash: Uint8Array }>} */
  const digestCache = new Map();
  const hashesFor = async (name) => {
    let entry = digestCache.get(name);
    if (!entry) {
      entry = {
        nameHash: new Uint8Array(await crypto.subtle.digest(name, leaf.issuer.bytes)),
        keyHash: new Uint8Array(await crypto.subtle.digest(name, issuerKeyBytes)),
      };
      digestCache.set(name, entry);
    }
    return entry;
  };

  /** @type {OcspSingleResponse[]} */
  const matching = [];
  let unsupportedHashErr = null;
  for (const s of basic.singles) {
    const serialMatches = equal(s.certId.serialBytes, leafSerialBytes);
    const alg = CERTID_HASH[s.certId.hashOid];
    if (!alg) {
      if (serialMatches && !unsupportedHashErr) {
        unsupportedHashErr = ocspError(
          codes.OCSP_PARSE,
          `stapled OCSP response uses CertID hash algorithm ${s.certId.hashOid}, which is not ` +
            'supported (SHA-1, SHA-256, SHA-384 and SHA-512 are)',
          { oid: s.certId.hashOid },
        );
      }
      continue;
    }
    if (s.certId.issuerNameHash.byteLength !== alg.length ||
        s.certId.issuerKeyHash.byteLength !== alg.length) {
      throw ocspError(
        codes.OCSP_PARSE,
        `stapled OCSP response CertID declares ${alg.name} but carries ` +
          `${s.certId.issuerNameHash.byteLength}/${s.certId.issuerKeyHash.byteLength}-byte hashes`,
        { oid: s.certId.hashOid },
      );
    }
    if (!serialMatches) continue;
    const { nameHash, keyHash } = await hashesFor(alg.name);
    if (equal(nameHash, s.certId.issuerNameHash) && equal(keyHash, s.certId.issuerKeyHash)) {
      matching.push(s);
    }
  }
  if (matching.length === 0) {
    if (unsupportedHashErr) throw unsupportedHashErr;
    const covered = basic.singles.map((s) => {
      const algName = CERTID_HASH[s.certId.hashOid]?.name ?? s.certId.hashOid;
      return `serial 0x${toHex(s.certId.serialBytes)} (${algName})`;
    });
    throw ocspError(
      codes.OCSP_MISMATCH,
      `stapled OCSP response does not cover certificate serial 0x${serialHex} issued by ` +
        `"${issuer.subjectText}"; it covers ${covered.length ? covered.join(', ') : 'no certificates'}. ` +
        'A response for a different certificate proves nothing about this one',
      { serial: serialHex, covered },
    );
  }

  // 2. Establish signer and verify signature over exact tbsResponseData bytes.
  const sha1 = async (b) => new Uint8Array(await crypto.subtle.digest('SHA-1', b));
  const rid = basic.responderId;
  const signedByIssuer = rid.kind === 'name'
    ? equal(rid.nameBytes, issuer.subjectBytes)
    : equal(rid.keyHash, await sha1(issuerKeyBytes));

  let delegated = false;
  if (signedByIssuer) {
    try {
      await verifySignedObject(
        {
          tbsBytes: basic.tbsBytes,
          signature: basic.signature,
          signatureAlgorithm: basic.signatureAlgorithm,
          subject: { text: 'the stapled OCSP response' },
        },
        issuer.spkiDer,
        issuer.subjectText,
        issuerSpki,
      );
    } catch (e) {
      throw ocspError(
        codes.OCSP_UNVERIFIED,
        `stapled OCSP response for serial 0x${serialHex} cannot be trusted: ${e?.message ?? e}`,
        { serial: serialHex, cause: e?.code },
      );
    }
  } else {
    // Allow responder rollover: try all matching certs in basic.certs until one validates.
    const candidates = [];
    for (const cert of basic.certs) {
      const match = rid.kind === 'name'
        ? equal(cert.subject.bytes, rid.nameBytes)
        : equal(await sha1(cert.spki.keyBytes), rid.keyHash);
      if (match) candidates.push(cert);
    }
    if (candidates.length === 0) {
      throw ocspError(
        codes.OCSP_UNVERIFIED,
        `stapled OCSP response is signed by ${describeResponderId(rid)}, which is neither the ` +
          `issuing CA "${issuer.subjectText}" nor any certificate attached to the response; ` +
          'there is no key to verify it against',
        { serial: serialHex },
      );
    }
    let lastErr = null;
    for (const responder of candidates) {
      try {
        await verifyDelegatedResponder(responder, issuer, issuerSpki, basic, now, serialHex);
        delegated = true;
        lastErr = null;
        break;
      } catch (e) {
        if (!lastErr) lastErr = e;
      }
    }
    if (lastErr) throw lastErr;
  }

  // 3. Fail-closed verdict across ALL matching responses: revoked > unknown > freshness.
  for (const single of matching) {
    if (single.status.kind === 'revoked') {
      const reason = single.status.reason;
      const reasonText = reason === null
        ? 'no reason given'
        : `reason ${CRL_REASON_NAME[reason] ?? 'unrecognized'}(${reason})`;
      throw ocspError(
        codes.OCSP_REVOKED,
        `OCSP: certificate serial 0x${serialHex} ("${leaf.subject.text}") is revoked, ` +
          `${reasonText}, since ${iso(single.status.revocationTime)}`,
        {
          serial: serialHex,
          subject: leaf.subject.text,
          revocationTime: single.status.revocationTime,
          reason,
          reasonName: reason === null ? null : CRL_REASON_NAME[reason] ?? null,
        },
      );
    }
  }
  for (const single of matching) {
    if (single.status.kind === 'unknown') {
      throw ocspError(
        codes.OCSP_UNKNOWN,
        `OCSP: the responder for "${issuer.subjectText}" does not know certificate serial ` +
          `0x${serialHex}; a serial the CA's own responder cannot vouch for is not treated as good`,
        { serial: serialHex },
      );
    }
  }

  // 4. Freshness: check producedAt and every matching `good` response's validity window.
  if (basic.producedAt > now + CLOCK_SKEW_MS) {
    throw ocspError(
      codes.OCSP_STALE,
      `stapled OCSP response for serial 0x${serialHex} has producedAt in the future: ` +
        `${iso(basic.producedAt)} vs now ${iso(now)} (skew allowance ${CLOCK_SKEW_MS / 1000}s)`,
      { serial: serialHex, producedAt: basic.producedAt, now },
    );
  }
  for (const single of matching) {
    if (single.thisUpdate > now + CLOCK_SKEW_MS) {
      throw ocspError(
        codes.OCSP_STALE,
        `stapled OCSP response for serial 0x${serialHex} is from the future: thisUpdate ` +
          `${iso(single.thisUpdate)} vs now ${iso(now)} (skew allowance ${CLOCK_SKEW_MS / 1000}s)`,
        { serial: serialHex, thisUpdate: single.thisUpdate, now },
      );
    }
    if (single.nextUpdate !== null) {
      if (single.nextUpdate - single.thisUpdate > MAX_OCSP_LIFETIME_MS) {
        throw ocspError(
          codes.OCSP_STALE,
          `stapled OCSP response for serial 0x${serialHex} validity window exceeds ` +
            `${MAX_OCSP_LIFETIME_MS / 86400000}-day maximum ` +
            `(${iso(single.thisUpdate)} .. ${iso(single.nextUpdate)})`,
          { serial: serialHex, thisUpdate: single.thisUpdate, nextUpdate: single.nextUpdate },
        );
      }
      if (now > single.nextUpdate + CLOCK_SKEW_MS) {
        throw ocspError(
          codes.OCSP_STALE,
          `stapled OCSP response for serial 0x${serialHex} expired: nextUpdate ` +
            `${iso(single.nextUpdate)} vs now ${iso(now)} (window ${iso(single.thisUpdate)} .. ` +
            `${iso(single.nextUpdate)})`,
          { serial: serialHex, thisUpdate: single.thisUpdate, nextUpdate: single.nextUpdate, now },
        );
      }
    } else if (now - single.thisUpdate > MAX_AGE_WITHOUT_NEXT_UPDATE_MS) {
      throw ocspError(
        codes.OCSP_STALE,
        `stapled OCSP response for serial 0x${serialHex} has no nextUpdate and its thisUpdate ` +
          `${iso(single.thisUpdate)} is older than the ${MAX_AGE_WITHOUT_NEXT_UPDATE_MS / 86400000}-day ` +
          `cap at now ${iso(now)}`,
        { serial: serialHex, thisUpdate: single.thisUpdate, now },
      );
    }
  }

  const primary = matching[0];
  return {
    status: 'good',
    producedAt: basic.producedAt,
    thisUpdate: primary.thisUpdate,
    nextUpdate: primary.nextUpdate,
    delegated,
  };
}
