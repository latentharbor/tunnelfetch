// AEAD record protection: nonce construction, inner-plaintext framing, TLS 1.3 and TLS 1.2.
// AES-GCM runs through WebCrypto; ChaCha20-Poly1305 runs through an injected implementation.

import { TlsError, TlsUnsupportedError, codes, hex16 } from '../errors.js';
import {
  CIPHER,
  CIPHER_PARAMS,
  CIPHER_NAME,
  MAX_PLAINTEXT,
  LEGACY_VERSION,
  TLS12,
  TLS13,
} from './constants.js';

const SEQ_MAX_BIGINT = (1n << 64n) - 1n;
const SEQ_MAX_NUMBER = Number.MAX_SAFE_INTEGER;

/**
 * Write a 64-bit big-endian sequence number into `out` at `offset`, or XOR it when `xor` is true.
 * Uses plain SMI integer math for Number counters (up to MAX_SAFE_INTEGER) and BigInt for 64-bit values.
 * @private
 * @param {Uint8Array} out
 * @param {number} offset
 * @param {number | bigint} seq
 * @param {boolean} xor
 */
function putSeq64(out, offset, seq, xor) {
  if (typeof seq === 'number') {
    if (seq < 0 || !Number.isInteger(seq)) {
      throw new TlsError(codes.CONFIG_INVALID, `invalid sequence number ${seq}`);
    }
    if (seq >= SEQ_MAX_NUMBER) {
      throw new TlsError(
        codes.TLS_RECORD,
        'record sequence number reached limit; the connection must rekey, not wrap',
        { seq: String(seq) },
      );
    }
    const hi = Math.floor(seq / 0x100000000);
    const lo = seq >>> 0;
    if (xor) {
      out[offset] ^= (hi >>> 24) & 0xff;
      out[offset + 1] ^= (hi >>> 16) & 0xff;
      out[offset + 2] ^= (hi >>> 8) & 0xff;
      out[offset + 3] ^= hi & 0xff;
      out[offset + 4] ^= (lo >>> 24) & 0xff;
      out[offset + 5] ^= (lo >>> 16) & 0xff;
      out[offset + 6] ^= (lo >>> 8) & 0xff;
      out[offset + 7] ^= lo & 0xff;
    } else {
      out[offset] = (hi >>> 24) & 0xff;
      out[offset + 1] = (hi >>> 16) & 0xff;
      out[offset + 2] = (hi >>> 8) & 0xff;
      out[offset + 3] = hi & 0xff;
      out[offset + 4] = (lo >>> 24) & 0xff;
      out[offset + 5] = (lo >>> 16) & 0xff;
      out[offset + 6] = (lo >>> 8) & 0xff;
      out[offset + 7] = lo & 0xff;
    }
    return;
  }
  if (seq < 0n) throw new TlsError(codes.CONFIG_INVALID, `negative sequence number ${seq}`);
  if (seq >= SEQ_MAX_BIGINT) {
    throw new TlsError(
      codes.TLS_RECORD,
      'record sequence number reached 2^64-1; the connection must rekey, not wrap',
      { seq: seq.toString() },
    );
  }
  let s = seq;
  for (let i = offset + 7; i >= offset; i--) {
    const b = Number(s & 0xffn);
    if (xor) out[i] ^= b;
    else out[i] = b;
    s >>= 8n;
  }
}

/**
 * TLS 1.3 per-record nonce: static_iv XOR left-padded 64-bit sequence number (RFC 8446 s5.3).
 * @param {Uint8Array} iv
 * @param {number | bigint} seq
 * @returns {Uint8Array}
 */
export function buildNonce(iv, seq) {
  const nonce = iv.slice();
  putSeq64(nonce, nonce.byteLength - 8, seq, true);
  return nonce;
}

/**
 * Record protection for one direction under one key.
 * @typedef {object} Aead
 * @property {number} version
 * @property {(seq: number | bigint, type: number, plaintext: Uint8Array,
 *   opts?: { padding?: number, scratch?: Uint8Array }) => Promise<Uint8Array>} encrypt
 * @property {(seq: number | bigint, body: Uint8Array, header: Uint8Array)
 *   => Promise<{ type: number, plaintext: Uint8Array }>} decrypt
 */

/**
 * @typedef {object} AeadOptions
 * @property {number} [version] `TLS13` (default) or `TLS12`
 * @property {number} cipher cipher suite id, must have CIPHER_PARAMS
 * @property {Uint8Array} key
 * @property {Uint8Array} iv 12-byte static IV for TLS 1.3, 4-byte implicit salt for TLS 1.2
 * @property {{seal: (k: Uint8Array, n: Uint8Array, p: Uint8Array, aad: Uint8Array) => Uint8Array,
 *             open: (k: Uint8Array, n: Uint8Array, c: Uint8Array, aad: Uint8Array) => Uint8Array | null}}
 *   [impl] caller-supplied AEAD, required for ChaCha20-Poly1305
 */

/**
 * Create record protection for one direction under one key.
 * @param {AeadOptions} opts
 * @returns {Promise<Aead>}
 */
export async function createAead({ version = TLS13, cipher, key, iv, impl = null }) {
  const params = CIPHER_PARAMS[cipher];
  if (!params || params.hash === undefined) {
    throw new TlsUnsupportedError(
      codes.TLS_CIPHER_UNSUPPORTED,
      `cipher suite ${hex16(cipher)} (${CIPHER_NAME[cipher] ?? 'unknown'}) has no AEAD parameters`,
      { cipher },
    );
  }
  if (version !== TLS12 && version !== TLS13) {
    throw new TlsError(
      codes.CONFIG_INVALID,
      `AEAD version ${hex16(version)} is not TLS 1.2/1.3`,
      { version },
    );
  }
  const { keyLen, ivLen, tagLen, fixedIvLen } = params;
  const wantIv = version === TLS13 ? ivLen : fixedIvLen;
  if (key.byteLength !== keyLen) {
    throw new TlsError(
      codes.CONFIG_INVALID,
      `key is ${key.byteLength} bytes; ${CIPHER_NAME[cipher]} needs ${keyLen}`,
      { cipher },
    );
  }
  if (iv.byteLength !== wantIv) {
    throw new TlsError(
      codes.CONFIG_INVALID,
      `iv is ${iv.byteLength} bytes; ${CIPHER_NAME[cipher]} needs ${wantIv} for this version`,
      { cipher, version },
    );
  }
  const isChaCha = cipher === CIPHER.TLS_CHACHA20_POLY1305_SHA256;
  if (isChaCha && (typeof impl?.seal !== 'function' || typeof impl?.open !== 'function')) {
    throw new TlsError(
      codes.CONFIG_INVALID,
      'ChaCha20-Poly1305 was negotiated but no implementation was supplied; pass one as ' +
        '`ciphers: { chacha20: impl }` with seal(key, nonce, plaintext, aad) and open(...)',
      { cipher },
    );
  }
  const gcmKey = isChaCha
    ? null
    : await crypto.subtle.importKey('raw', key, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  const chachaKey = isChaCha ? key.slice() : null;
  const seal = async (nonce, aad, plain) =>
    isChaCha
      ? impl.seal(chachaKey, nonce, plain, aad)
      : new Uint8Array(
          await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: tagLen * 8 },
            gcmKey,
            plain,
          ),
        );
  const open = async (nonce, aad, ct) => {
    if (isChaCha) return impl.open(chachaKey, nonce, ct, aad);
    try {
      return new Uint8Array(
        await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: tagLen * 8 },
          gcmKey,
          ct,
        ),
      );
    } catch {
      return null;
    }
  };
  const staticIv = iv.slice();
  const tagFailure = () =>
    new TlsError(
      codes.TLS_RECORD,
      'AEAD authentication failed: record tag or additional data did not verify',
      { alert: 'bad_record_mac' },
    );

  if (version === TLS13) {
    return {
      version,
      async encrypt(seq, type, plaintext, { padding = 0, scratch } = {}) {
        if (!Number.isInteger(padding) || padding < 0) {
          throw new TlsError(
            codes.CONFIG_INVALID,
            `padding ${padding} is not a non-negative integer`,
          );
        }
        const ptLen = plaintext.byteLength;
        if (ptLen > MAX_PLAINTEXT) {
          throw new TlsError(
            codes.CONFIG_INVALID,
            `plaintext of ${ptLen} bytes exceeds ${MAX_PLAINTEXT}; fragment first`,
            { length: ptLen },
          );
        }
        const pad = Math.min(padding, MAX_PLAINTEXT - ptLen);
        const innerLen = ptLen + 1 + pad;
        const inner =
          scratch && scratch.byteLength >= innerLen
            ? scratch.subarray(0, innerLen)
            : new Uint8Array(innerLen);
        inner.set(plaintext, 0);
        inner[ptLen] = type;
        if (pad > 0 && scratch) inner.fill(0, ptLen + 1, innerLen);
        const ctLen = innerLen + tagLen;
        const aad = new Uint8Array(5);
        aad[0] = 23;
        aad[1] = LEGACY_VERSION >>> 8;
        aad[2] = LEGACY_VERSION & 0xff;
        aad[3] = ctLen >>> 8;
        aad[4] = ctLen & 0xff;
        const nonce = buildNonce(staticIv, seq);
        return await seal(nonce, aad, inner);
      },

      async decrypt(seq, body, header) {
        if (header.byteLength !== 5) {
          throw new TlsError(
            codes.CONFIG_INVALID,
            `AAD must be the 5 header bytes, got ${header.byteLength}`,
          );
        }
        if (body.byteLength < tagLen + 1) {
          throw new TlsError(
            codes.TLS_RECORD,
            `encrypted record body of ${body.byteLength} bytes is shorter than tag+1 (${tagLen + 1})`,
            { length: body.byteLength, alert: 'bad_record_mac' },
          );
        }
        const nonce = buildNonce(staticIv, seq);
        let inner;
        try {
          inner = await open(nonce, header, body);
        } catch {
          throw tagFailure();
        }
        if (inner == null) throw tagFailure();
        let i = inner.byteLength - 1;
        while (i >= 0 && inner[i] === 0) i--;
        if (i < 0) {
          throw new TlsError(
            codes.TLS_RECORD,
            'record plaintext is all padding with no content type byte',
            { alert: 'unexpected_message' },
          );
        }
        const type = inner[i];
        const plaintext = inner.subarray(0, i);
        if (plaintext.byteLength > MAX_PLAINTEXT) {
          throw new TlsError(
            codes.TLS_RECORD,
            `record plaintext of ${plaintext.byteLength} bytes exceeds ${MAX_PLAINTEXT}`,
            { length: plaintext.byteLength, alert: 'record_overflow' },
          );
        }
        return { type, plaintext };
      },
    };
  }

  // ------------------------------------------------------------------ TLS 1.2 (RFC 5288)
  return {
    version,
    async encrypt(seq, type, plaintext, { padding = 0 } = {}) {
      if (padding !== 0) {
        throw new TlsError(codes.CONFIG_INVALID, 'record padding is a TLS 1.3 feature', {});
      }
      const ptLen = plaintext.byteLength;
      if (ptLen > MAX_PLAINTEXT) {
        throw new TlsError(
          codes.CONFIG_INVALID,
          `plaintext of ${ptLen} bytes exceeds ${MAX_PLAINTEXT}; fragment first`,
          { length: ptLen },
        );
      }
      const nonce = new Uint8Array(12);
      nonce.set(staticIv, 0);
      putSeq64(nonce, 4, seq, false);
      const aad = new Uint8Array(13);
      aad.set(nonce.subarray(4, 12), 0);
      aad[8] = type;
      aad[9] = TLS12 >>> 8;
      aad[10] = TLS12 & 0xff;
      aad[11] = ptLen >>> 8;
      aad[12] = ptLen & 0xff;
      const ct = await seal(nonce, aad, plaintext);
      const out = new Uint8Array(8 + ct.byteLength);
      out.set(nonce.subarray(4, 12), 0);
      out.set(ct, 8);
      return out;
    },

    async decrypt(seq, body, header) {
      if (header.byteLength !== 5) {
        throw new TlsError(
          codes.CONFIG_INVALID,
          `header must be 5 bytes, got ${header.byteLength}`,
        );
      }
      if (body.byteLength < 8 + tagLen) {
        throw new TlsError(
          codes.TLS_RECORD,
          `encrypted record body of ${body.byteLength} bytes is shorter than nonce+tag (${8 + tagLen})`,
          { length: body.byteLength, alert: 'bad_record_mac' },
        );
      }
      const ptLen = body.byteLength - 8 - tagLen;
      if (ptLen > MAX_PLAINTEXT) {
        throw new TlsError(
          codes.TLS_RECORD,
          `record plaintext of ${ptLen} bytes exceeds ${MAX_PLAINTEXT}`,
          { length: ptLen, alert: 'record_overflow' },
        );
      }
      const nonce = new Uint8Array(12);
      nonce.set(staticIv, 0);
      nonce.set(body.subarray(0, 8), 4);
      const aad = new Uint8Array(13);
      putSeq64(aad, 0, seq, false);
      aad[8] = header[0];
      aad[9] = header[1];
      aad[10] = header[2];
      aad[11] = ptLen >>> 8;
      aad[12] = ptLen & 0xff;
      let plaintext;
      try {
        plaintext = await open(nonce, aad, body.subarray(8));
      } catch {
        throw tagFailure();
      }
      if (plaintext == null) throw tagFailure();
      return { type: header[0], plaintext };
    },
  };
}
