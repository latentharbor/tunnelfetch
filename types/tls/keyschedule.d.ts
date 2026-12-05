/** @typedef {'SHA-256' | 'SHA-384'} ScheduleHash */
/**
 * @param {ScheduleHash} hash
 * @returns {number} digest length in bytes; throws for any other hash name
 */
export function hashLength(hash: ScheduleHash): number;
/**
 * Import a raw HMAC key (substituting HashLen zeros for empty keys per RFC 2104 / RFC 5869).
 * @private
 * @param {ScheduleHash} hash
 * @param {Uint8Array} keyBytes
 * @returns {Promise<CryptoKey>}
 */
export function importHmacKey(hash: ScheduleHash, keyBytes: Uint8Array): Promise<CryptoKey>;
/**
 * HMAC-Hash(key, data).
 * @param {ScheduleHash} hash
 * @param {Uint8Array} keyBytes
 * @param {Uint8Array} data
 * @returns {Promise<Uint8Array>}
 */
export function hmac(hash: ScheduleHash, keyBytes: Uint8Array, data: Uint8Array): Promise<Uint8Array>;
/**
 * HKDF-Extract(salt, IKM) = HMAC-Hash(salt, IKM). RFC 5869 s2.2.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} salt
 * @param {Uint8Array} ikm
 * @returns {Promise<Uint8Array>}
 */
export function hkdfExtract(hash: ScheduleHash, salt: Uint8Array, ikm: Uint8Array): Promise<Uint8Array>;
/**
 * HKDF-Expand(PRK, info, L). RFC 5869 s2.3.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} prk
 * @param {Uint8Array} info
 * @param {number} length
 * @returns {Promise<Uint8Array>}
 */
export function hkdfExpand(hash: ScheduleHash, prk: Uint8Array, info: Uint8Array, length: number): Promise<Uint8Array>;
/**
 * Encode the RFC 8446 s7.1 HkdfLabel struct.
 * @param {string} label label WITHOUT the "tls13 " prefix
 * @param {Uint8Array} context
 * @param {number} length
 * @returns {Uint8Array}
 */
export function hkdfLabel(label: string, context: Uint8Array, length: number): Uint8Array;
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
export function hkdfExpandLabelWithKey(hash: ScheduleHash, key: CryptoKey, label: string, context: Uint8Array, length: number): Promise<Uint8Array>;
/**
 * HKDF-Expand-Label(Secret, Label, Context, Length). RFC 8446 s7.1.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} secret
 * @param {string} label
 * @param {Uint8Array} context
 * @param {number} length
 * @returns {Promise<Uint8Array>}
 */
export function hkdfExpandLabel(hash: ScheduleHash, secret: Uint8Array, label: string, context: Uint8Array, length: number): Promise<Uint8Array>;
/**
 * Derive-Secret(Secret, Label, Messages) — transcript passed already hashed.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} secret
 * @param {string} label
 * @param {Uint8Array} transcriptHash
 * @returns {Promise<Uint8Array>}
 */
export function deriveSecret(hash: ScheduleHash, secret: Uint8Array, label: string, transcriptHash: Uint8Array): Promise<Uint8Array>;
/**
 * Hash of the empty string (cached per hash).
 * @param {ScheduleHash} hash
 * @returns {Promise<Uint8Array>}
 */
export function emptyHash(hash: ScheduleHash): Promise<Uint8Array>;
/**
 * Early Secret = HKDF-Extract(salt: 0, IKM: PSK or zeros). Cached for non-resumed handshakes.
 * @param {ScheduleHash} hash
 * @param {Uint8Array | null} [psk]
 * @returns {Promise<Uint8Array>}
 */
export function earlySecret(hash: ScheduleHash, psk?: Uint8Array | null): Promise<Uint8Array>;
/**
 * Handshake Secret = HKDF-Extract(Derive-Secret(early, "derived", ""), ECDHE).
 * @param {ScheduleHash} hash
 * @param {Uint8Array} early
 * @param {Uint8Array} ecdheShared
 * @returns {Promise<Uint8Array>}
 */
export function deriveHandshakeSecret(hash: ScheduleHash, early: Uint8Array, ecdheShared: Uint8Array): Promise<Uint8Array>;
/**
 * Master Secret = HKDF-Extract(Derive-Secret(handshake, "derived", ""), 0).
 * @param {ScheduleHash} hash
 * @param {Uint8Array} handshakeSecret
 * @returns {Promise<Uint8Array>}
 */
export function deriveMasterSecret(hash: ScheduleHash, handshakeSecret: Uint8Array): Promise<Uint8Array>;
/**
 * {client,server}_handshake_traffic_secret. Transcript: ClientHello..ServerHello.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} handshakeSecret
 * @param {Uint8Array} transcriptHash
 * @returns {Promise<{ client: Uint8Array, server: Uint8Array }>}
 */
export function handshakeTrafficSecrets(hash: ScheduleHash, handshakeSecret: Uint8Array, transcriptHash: Uint8Array): Promise<{
    client: Uint8Array;
    server: Uint8Array;
}>;
/**
 * {client,server}_application_traffic_secret_0 and (unless suppressed) exporter_master_secret.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} masterSecret
 * @param {Uint8Array} transcriptHash
 * @param {{ exporter?: boolean }} [opts]
 * @returns {Promise<{ client: Uint8Array, server: Uint8Array, exporterMaster?: Uint8Array }>}
 */
export function applicationTrafficSecrets(hash: ScheduleHash, masterSecret: Uint8Array, transcriptHash: Uint8Array, { exporter }?: {
    exporter?: boolean;
}): Promise<{
    client: Uint8Array;
    server: Uint8Array;
    exporterMaster?: Uint8Array;
}>;
/**
 * resumption_master_secret. Transcript: ClientHello..client Finished.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} masterSecret
 * @param {Uint8Array} transcriptHash
 * @returns {Promise<Uint8Array>}
 */
export function resumptionMasterSecret(hash: ScheduleHash, masterSecret: Uint8Array, transcriptHash: Uint8Array): Promise<Uint8Array>;
/**
 * Ticket PSK: HKDF-Expand-Label(res master, "resumption", nonce).
 * @param {ScheduleHash} hash
 * @param {Uint8Array} resumptionMaster
 * @param {Uint8Array} ticketNonce
 * @returns {Promise<Uint8Array>}
 */
export function resumptionPsk(hash: ScheduleHash, resumptionMaster: Uint8Array, ticketNonce: Uint8Array): Promise<Uint8Array>;
/**
 * binder_key = Derive-Secret(Early Secret, "res binder", ""). RFC 8446 s7.1.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} early
 * @returns {Promise<Uint8Array>}
 */
export function resumptionBinderKey(hash: ScheduleHash, early: Uint8Array): Promise<Uint8Array>;
/**
 * finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length). RFC 8446 s4.4.4.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} trafficSecret
 * @returns {Promise<Uint8Array>}
 */
export function finishedKey(hash: ScheduleHash, trafficSecret: Uint8Array): Promise<Uint8Array>;
/**
 * verify_data = HMAC(finished_key, Transcript-Hash).
 * @param {ScheduleHash} hash
 * @param {Uint8Array} trafficSecret
 * @param {Uint8Array} transcriptHash
 * @returns {Promise<Uint8Array>}
 */
export function finishedVerifyData(hash: ScheduleHash, trafficSecret: Uint8Array, transcriptHash: Uint8Array): Promise<Uint8Array>;
/**
 * [sender]_write_key and [sender]_write_iv from a traffic secret. RFC 8446 s7.3.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} trafficSecret
 * @param {number} keyLen
 * @param {number} ivLen
 * @returns {Promise<{ key: Uint8Array, iv: Uint8Array }>}
 */
export function trafficKeys(hash: ScheduleHash, trafficSecret: Uint8Array, keyLen: number, ivLen: number): Promise<{
    key: Uint8Array;
    iv: Uint8Array;
}>;
/**
 * Derive write key, IV, and finished_key from a handshake traffic secret with a single PRK import.
 * @private
 * @param {ScheduleHash} hash
 * @param {Uint8Array} trafficSecret
 * @param {number} keyLen
 * @param {number} ivLen
 * @returns {Promise<{ key: Uint8Array, iv: Uint8Array, finishedKey: Uint8Array }>}
 */
export function trafficAndFinishedKeys(hash: ScheduleHash, trafficSecret: Uint8Array, keyLen: number, ivLen: number): Promise<{
    key: Uint8Array;
    iv: Uint8Array;
    finishedKey: Uint8Array;
}>;
/**
 * application_traffic_secret_N+1 for KeyUpdate. RFC 8446 s7.2.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} trafficSecret
 * @returns {Promise<Uint8Array>}
 */
export function nextTrafficSecret(hash: ScheduleHash, trafficSecret: Uint8Array): Promise<Uint8Array>;
/**
 * PRF(secret, label, seed) = P_<hash>(secret, label + seed).
 * @param {ScheduleHash} hash
 * @param {Uint8Array} secret
 * @param {string} label
 * @param {Uint8Array} seed
 * @param {number} length
 * @returns {Promise<Uint8Array>}
 */
export function prf12(hash: ScheduleHash, secret: Uint8Array, label: string, seed: Uint8Array, length: number): Promise<Uint8Array>;
/**
 * master_secret = PRF(pre_master, "master secret", client_random + server_random)[0..47].
 * @param {ScheduleHash} hash
 * @param {Uint8Array} preMaster
 * @param {Uint8Array} clientRandom
 * @param {Uint8Array} serverRandom
 * @returns {Promise<Uint8Array>}
 */
export function masterSecret12(hash: ScheduleHash, preMaster: Uint8Array, clientRandom: Uint8Array, serverRandom: Uint8Array): Promise<Uint8Array>;
/**
 * RFC 7627 extended master secret bound to the handshake session hash.
 * @param {ScheduleHash} hash
 * @param {Uint8Array} preMaster
 * @param {Uint8Array} sessionHash
 * @returns {Promise<Uint8Array>}
 */
export function extendedMasterSecret12(hash: ScheduleHash, preMaster: Uint8Array, sessionHash: Uint8Array): Promise<Uint8Array>;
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
export function keyBlock12(hash: ScheduleHash, master: Uint8Array, clientRandom: Uint8Array, serverRandom: Uint8Array, { keyLen, fixedIvLen }: {
    keyLen: number;
    fixedIvLen: number;
}): Promise<{
    clientWriteKey: Uint8Array;
    serverWriteKey: Uint8Array;
    clientWriteIv: Uint8Array;
    serverWriteIv: Uint8Array;
}>;
/**
 * verify_data = PRF(master, "client finished" | "server finished", Hash(messages))[0..11].
 * @param {ScheduleHash} hash
 * @param {Uint8Array} master
 * @param {'client finished' | 'server finished'} label
 * @param {Uint8Array} transcriptHash
 * @returns {Promise<Uint8Array>}
 */
export function verifyData12(hash: ScheduleHash, master: Uint8Array, label: "client finished" | "server finished", transcriptHash: Uint8Array): Promise<Uint8Array>;
export type ScheduleHash = "SHA-256" | "SHA-384";
