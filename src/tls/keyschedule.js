// TLS key schedule: HKDF (RFC 5869), TLS 1.3 schedule (RFC 8446 s7.1), TLS 1.2 PRF (RFC 5246 s5).
// Built exclusively on WebCrypto (SHA-256 and SHA-384 only).

import { TlsError, codes } from '../errors.js';
import { concat, u8, utf8 } from '../util/bytes.js';

const EMPTY = new Uint8Array(0);

const HASH_PARAMS = {
  'SHA-256': { len: 32 },
  'SHA-384': { len: 48 },
};

/** @typedef {'SHA-256' | 'SHA-384'} ScheduleHash */

/**
 * @param {ScheduleHash} hash
 * @returns {number} digest length in bytes; throws for any other hash name
 */
export function hashLength(hash) {
  const p = HASH_PARAMS[hash];
  if (!p) {
    throw new TlsError(
      codes.CONFIG_INVALID,
      `hash ${JSON.stringify(hash)} is not one of SHA-256/SHA-384; no negotiable cipher suite uses it`,
      { hash },
    );
  }
  return p.len;
}

const zeros = (n) => new Uint8Array(n);

/**
 * Import a raw HMAC key (substituting HashLen zeros for empty keys per RFC 2104 / RFC 5869).
 * @private
 * @param {ScheduleHash} hash
 * @param {Uint8Array} keyBytes
 * @returns {Promise<CryptoKey>}
 */
export async function importHmacKey(hash, keyBytes) {
  const raw = keyBytes.byteLength === 0 ? zeros(hashLength(hash)) : keyBytes;
  return crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash }, false, ['sign']);
}

/**
 * HMAC-Hash(key, data).
 * @param {ScheduleHash} hash
 * @param {Uint8Array} keyBytes
 * @param {Uint8Array} data
 * @returns {Promise<Uint8Array>}
 */
export async function hmac(hash, keyBytes, data) {
  const key = await importHmacKey(hash, keyBytes);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, data));
}

/**
 * HKDF-Extract(salt, IKM) = HMAC-Hash(salt, IKM). RFC 5869 s2.2.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} salt
 * @param {Uint8Array} ikm
 * @returns {Promise<Uint8Array>}
 */
export async function hkdfExtract(hash, salt, ikm) {
  return hmac(hash, salt, ikm);
}

/**
 * HKDF-Expand using a pre-imported HMAC CryptoKey.
 * @private
 * @param {ScheduleHash} hash
 * @param {CryptoKey} key
 * @param {Uint8Array} info
 * @param {number} length
 * @returns {Promise<Uint8Array>}
 */
async function hkdfExpandWithKey(hash, key, info, length) {
  const len = hashLength(hash);
  const n = Math.ceil(length / len);
  if (!Number.isInteger(length) || length < 1 || n > 255) {
    throw new TlsError(
      codes.CONFIG_INVALID,
      `HKDF-Expand length ${length} outside 1..${255 * len}`,
      { length },
    );
  }
  if (n === 1) {
    const input = new Uint8Array(info.byteLength + 1);
    input.set(info, 0);
    input[info.byteLength] = 1;
    const t = new Uint8Array(await crypto.subtle.sign('HMAC', key, input));
    return length === len ? t : t.subarray(0, length);
  }
  const out = new Uint8Array(length);
  let t = EMPTY;
  for (let i = 1, o = 0; i <= n; i++, o += len) {
    t = new Uint8Array(await crypto.subtle.sign('HMAC', key, concat([t, info, u8(i)])));
    out.set(t.subarray(0, Math.min(len, length - o)), o);
  }
  return out;
}

/**
 * HKDF-Expand(PRK, info, L). RFC 5869 s2.3.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} prk
 * @param {Uint8Array} info
 * @param {number} length
 * @returns {Promise<Uint8Array>}
 */
export async function hkdfExpand(hash, prk, info, length) {
  const key = await importHmacKey(hash, prk);
  return hkdfExpandWithKey(hash, key, info, length);
}

/**
 * Encode the RFC 8446 s7.1 HkdfLabel struct.
 * @param {string} label label WITHOUT the "tls13 " prefix
 * @param {Uint8Array} context
 * @param {number} length
 * @returns {Uint8Array}
 */
export function hkdfLabel(label, context, length) {
  const full = utf8('tls13 ' + label);
  const fl = full.byteLength;
  const cl = context.byteLength;
  if (fl < 7 || fl > 255) {
    throw new TlsError(codes.CONFIG_INVALID, `HkdfLabel label is ${fl} bytes, outside 7..255`, {
      label,
    });
  }
  if (cl > 255) {
    throw new TlsError(codes.CONFIG_INVALID, `HkdfLabel context is ${cl} bytes, over 255`, {
      contextLength: cl,
    });
  }
  if (length < 1 || length > 0xffff) {
    throw new TlsError(codes.CONFIG_INVALID, `HkdfLabel output length ${length} outside 1..65535`, {
      length,
    });
  }
  const out = new Uint8Array(4 + fl + cl);
  out[0] = length >>> 8;
  out[1] = length & 0xff;
  out[2] = fl;
  out.set(full, 3);
  out[3 + fl] = cl;
  out.set(context, 4 + fl);
  return out;
}

/**
 * HKDF-Expand-Label using a pre-imported HMAC CryptoKey.
 * @private
 * @param {ScheduleHash} hash
 * @param {CryptoKey} key
 * @param {string} label
 * @param {Uint8Array} context
 * @param {number} length
 * @returns {Promise<Uint8Array>}
 */
export async function hkdfExpandLabelWithKey(hash, key, label, context, length) {
  return hkdfExpandWithKey(hash, key, hkdfLabel(label, context, length), length);
}

/**
 * HKDF-Expand-Label(Secret, Label, Context, Length). RFC 8446 s7.1.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} secret
 * @param {string} label
 * @param {Uint8Array} context
 * @param {number} length
 * @returns {Promise<Uint8Array>}
 */
export async function hkdfExpandLabel(hash, secret, label, context, length) {
  return hkdfExpand(hash, secret, hkdfLabel(label, context, length), length);
}

/**
 * Derive-Secret(Secret, Label, Messages) — transcript passed already hashed.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} secret
 * @param {string} label
 * @param {Uint8Array} transcriptHash
 * @returns {Promise<Uint8Array>}
 */
export async function deriveSecret(hash, secret, label, transcriptHash) {
  return hkdfExpandLabel(hash, secret, label, transcriptHash, hashLength(hash));
}

const emptyHashCache = new Map();
const zeroEarlyCache = new Map();
const zeroEarlyDerivedCache = new Map();

/**
 * Hash of the empty string (cached per hash).
 * @param {ScheduleHash} hash
 * @returns {Promise<Uint8Array>}
 */
export async function emptyHash(hash) {
  hashLength(hash);
  let d = emptyHashCache.get(hash);
  if (!d) {
    d = new Uint8Array(await crypto.subtle.digest(hash, EMPTY));
    emptyHashCache.set(hash, d);
  }
  return d;
}

// ---------------------------------------------------------------- TLS 1.3 schedule (s7.1)

/**
 * Early Secret = HKDF-Extract(salt: 0, IKM: PSK or zeros). Cached for non-resumed handshakes.
 * @param {ScheduleHash} hash
 * @param {Uint8Array | null} [psk]
 * @returns {Promise<Uint8Array>}
 */
export async function earlySecret(hash, psk) {
  const len = hashLength(hash);
  if (psk == null) {
    let cached = zeroEarlyCache.get(hash);
    if (!cached) {
      cached = await hkdfExtract(hash, EMPTY, zeros(len));
      zeroEarlyCache.set(hash, cached);
    }
    return cached;
  }
  return hkdfExtract(hash, EMPTY, psk);
}

/**
 * Handshake Secret = HKDF-Extract(Derive-Secret(early, "derived", ""), ECDHE).
 * @param {ScheduleHash} hash
 * @param {Uint8Array} early
 * @param {Uint8Array} ecdheShared
 * @returns {Promise<Uint8Array>}
 */
export async function deriveHandshakeSecret(hash, early, ecdheShared) {
  let derived;
  if (early === zeroEarlyCache.get(hash)) {
    derived = zeroEarlyDerivedCache.get(hash);
    if (!derived) {
      derived = await deriveSecret(hash, early, 'derived', await emptyHash(hash));
      zeroEarlyDerivedCache.set(hash, derived);
    }
  } else {
    derived = await deriveSecret(hash, early, 'derived', await emptyHash(hash));
  }
  return hkdfExtract(hash, derived, ecdheShared);
}

/**
 * Master Secret = HKDF-Extract(Derive-Secret(handshake, "derived", ""), 0).
 * @param {ScheduleHash} hash
 * @param {Uint8Array} handshakeSecret
 * @returns {Promise<Uint8Array>}
 */
export async function deriveMasterSecret(hash, handshakeSecret) {
  const len = hashLength(hash);
  const derived = await deriveSecret(hash, handshakeSecret, 'derived', await emptyHash(hash));
  return hkdfExtract(hash, derived, zeros(len));
}

/**
 * {client,server}_handshake_traffic_secret. Transcript: ClientHello..ServerHello.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} handshakeSecret
 * @param {Uint8Array} transcriptHash
 * @returns {Promise<{ client: Uint8Array, server: Uint8Array }>}
 */
export async function handshakeTrafficSecrets(hash, handshakeSecret, transcriptHash) {
  const len = hashLength(hash);
  const key = await importHmacKey(hash, handshakeSecret);
  const [client, server] = await Promise.all([
    hkdfExpandLabelWithKey(hash, key, 'c hs traffic', transcriptHash, len),
    hkdfExpandLabelWithKey(hash, key, 's hs traffic', transcriptHash, len),
  ]);
  return { client, server };
}

/**
 * {client,server}_application_traffic_secret_0 and (unless suppressed) exporter_master_secret.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} masterSecret
 * @param {Uint8Array} transcriptHash
 * @param {{ exporter?: boolean }} [opts]
 * @returns {Promise<{ client: Uint8Array, server: Uint8Array, exporterMaster?: Uint8Array }>}
 */
export async function applicationTrafficSecrets(
  hash,
  masterSecret,
  transcriptHash,
  { exporter = true } = {},
) {
  const len = hashLength(hash);
  const key = await importHmacKey(hash, masterSecret);
  if (exporter) {
    const [client, server, exporterMaster] = await Promise.all([
      hkdfExpandLabelWithKey(hash, key, 'c ap traffic', transcriptHash, len),
      hkdfExpandLabelWithKey(hash, key, 's ap traffic', transcriptHash, len),
      hkdfExpandLabelWithKey(hash, key, 'exp master', transcriptHash, len),
    ]);
    return { client, server, exporterMaster };
  }
  const [client, server] = await Promise.all([
    hkdfExpandLabelWithKey(hash, key, 'c ap traffic', transcriptHash, len),
    hkdfExpandLabelWithKey(hash, key, 's ap traffic', transcriptHash, len),
  ]);
  return { client, server };
}

/**
 * resumption_master_secret. Transcript: ClientHello..client Finished.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} masterSecret
 * @param {Uint8Array} transcriptHash
 * @returns {Promise<Uint8Array>}
 */
export async function resumptionMasterSecret(hash, masterSecret, transcriptHash) {
  return deriveSecret(hash, masterSecret, 'res master', transcriptHash);
}

/**
 * Ticket PSK: HKDF-Expand-Label(res master, "resumption", nonce).
 * @param {ScheduleHash} hash
 * @param {Uint8Array} resumptionMaster
 * @param {Uint8Array} ticketNonce
 * @returns {Promise<Uint8Array>}
 */
export async function resumptionPsk(hash, resumptionMaster, ticketNonce) {
  return hkdfExpandLabel(hash, resumptionMaster, 'resumption', ticketNonce, hashLength(hash));
}

/**
 * binder_key = Derive-Secret(Early Secret, "res binder", ""). RFC 8446 s7.1.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} early
 * @returns {Promise<Uint8Array>}
 */
export async function resumptionBinderKey(hash, early) {
  return deriveSecret(hash, early, 'res binder', await emptyHash(hash));
}

/**
 * finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length). RFC 8446 s4.4.4.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} trafficSecret
 * @returns {Promise<Uint8Array>}
 */
export async function finishedKey(hash, trafficSecret) {
  return hkdfExpandLabel(hash, trafficSecret, 'finished', EMPTY, hashLength(hash));
}

/**
 * verify_data = HMAC(finished_key, Transcript-Hash).
 * @param {ScheduleHash} hash
 * @param {Uint8Array} trafficSecret
 * @param {Uint8Array} transcriptHash
 * @returns {Promise<Uint8Array>}
 */
export async function finishedVerifyData(hash, trafficSecret, transcriptHash) {
  return hmac(hash, await finishedKey(hash, trafficSecret), transcriptHash);
}

/**
 * [sender]_write_key and [sender]_write_iv from a traffic secret. RFC 8446 s7.3.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} trafficSecret
 * @param {number} keyLen
 * @param {number} ivLen
 * @returns {Promise<{ key: Uint8Array, iv: Uint8Array }>}
 */
export async function trafficKeys(hash, trafficSecret, keyLen, ivLen) {
  const prk = await importHmacKey(hash, trafficSecret);
  const [key, iv] = await Promise.all([
    hkdfExpandLabelWithKey(hash, prk, 'key', EMPTY, keyLen),
    hkdfExpandLabelWithKey(hash, prk, 'iv', EMPTY, ivLen),
  ]);
  return { key, iv };
}

/**
 * Derive write key, IV, and finished_key from a handshake traffic secret with a single PRK import.
 * @private
 * @param {ScheduleHash} hash
 * @param {Uint8Array} trafficSecret
 * @param {number} keyLen
 * @param {number} ivLen
 * @returns {Promise<{ key: Uint8Array, iv: Uint8Array, finishedKey: Uint8Array }>}
 */
export async function trafficAndFinishedKeys(hash, trafficSecret, keyLen, ivLen) {
  const len = hashLength(hash);
  const prk = await importHmacKey(hash, trafficSecret);
  const [key, iv, finKey] = await Promise.all([
    hkdfExpandLabelWithKey(hash, prk, 'key', EMPTY, keyLen),
    hkdfExpandLabelWithKey(hash, prk, 'iv', EMPTY, ivLen),
    hkdfExpandLabelWithKey(hash, prk, 'finished', EMPTY, len),
  ]);
  return { key, iv, finishedKey: finKey };
}

/**
 * application_traffic_secret_N+1 for KeyUpdate. RFC 8446 s7.2.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} trafficSecret
 * @returns {Promise<Uint8Array>}
 */
export async function nextTrafficSecret(hash, trafficSecret) {
  return hkdfExpandLabel(hash, trafficSecret, 'traffic upd', EMPTY, hashLength(hash));
}

// ---------------------------------------------------------------- TLS 1.2 PRF (RFC 5246 s5)

/**
 * PRF(secret, label, seed) = P_<hash>(secret, label + seed).
 * @param {ScheduleHash} hash
 * @param {Uint8Array} secret
 * @param {string} label
 * @param {Uint8Array} seed
 * @param {number} length
 * @returns {Promise<Uint8Array>}
 */
export async function prf12(hash, secret, label, seed, length) {
  if (!Number.isInteger(length) || length < 1) {
    throw new TlsError(codes.CONFIG_INVALID, `PRF length ${length} is not a positive integer`, {
      length,
    });
  }
  const len = hashLength(hash);
  const labelSeed = concat([utf8(label), seed]);
  const key = await importHmacKey(hash, secret);
  const mac = async (data) => new Uint8Array(await crypto.subtle.sign('HMAC', key, data));
  const out = new Uint8Array(length);
  let a = labelSeed;
  for (let o = 0; o < length; o += len) {
    a = await mac(a);
    const t = await mac(concat([a, labelSeed]));
    out.set(t.subarray(0, Math.min(t.byteLength, length - o)), o);
  }
  return out;
}

/**
 * master_secret = PRF(pre_master, "master secret", client_random + server_random)[0..47].
 * @param {ScheduleHash} hash
 * @param {Uint8Array} preMaster
 * @param {Uint8Array} clientRandom
 * @param {Uint8Array} serverRandom
 * @returns {Promise<Uint8Array>}
 */
export async function masterSecret12(hash, preMaster, clientRandom, serverRandom) {
  return prf12(hash, preMaster, 'master secret', concat([clientRandom, serverRandom]), 48);
}

/**
 * RFC 7627 extended master secret bound to the handshake session hash.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} preMaster
 * @param {Uint8Array} sessionHash
 * @returns {Promise<Uint8Array>}
 */
export async function extendedMasterSecret12(hash, preMaster, sessionHash) {
  return prf12(hash, preMaster, 'extended master secret', sessionHash, 48);
}

/**
 * AEAD key_block = PRF(master, "key expansion", server_random + client_random). RFC 5246 s6.3.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} master
 * @param {Uint8Array} clientRandom
 * @param {Uint8Array} serverRandom
 * @param {{ keyLen: number, fixedIvLen: number }} lens
 * @returns {Promise<{ clientWriteKey: Uint8Array, serverWriteKey: Uint8Array,
 *   clientWriteIv: Uint8Array, serverWriteIv: Uint8Array }>}
 */
export async function keyBlock12(hash, master, clientRandom, serverRandom, { keyLen, fixedIvLen }) {
  const need = 2 * keyLen + 2 * fixedIvLen;
  const block = await prf12(hash, master, 'key expansion', concat([serverRandom, clientRandom]), need);
  let o = 0;
  const take = (n) => block.subarray(o, (o += n));
  return {
    clientWriteKey: take(keyLen),
    serverWriteKey: take(keyLen),
    clientWriteIv: take(fixedIvLen),
    serverWriteIv: take(fixedIvLen),
  };
}

/**
 * verify_data = PRF(master, "client finished" | "server finished", Hash(messages))[0..11].
 * @param {ScheduleHash} hash
 * @param {Uint8Array} master
 * @param {'client finished' | 'server finished'} label
 * @param {Uint8Array} transcriptHash
 * @returns {Promise<Uint8Array>}
 */
export async function verifyData12(hash, master, label, transcriptHash) {
  if (label !== 'client finished' && label !== 'server finished') {
    throw new TlsError(
      codes.CONFIG_INVALID,
      `verify_data label ${JSON.stringify(label)} is not 'client finished' or 'server finished'`,
      { label },
    );
  }
  return prf12(hash, master, label, transcriptHash, 12);
}
