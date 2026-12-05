// Running handshake transcript hash (RFC 8446 s4.4.1).

import { TlsError, codes } from '../errors.js';
import { concat, u8, u24 } from '../util/bytes.js';
import { HANDSHAKE_TYPE } from './constants.js';
import { hashLength } from './keyschedule.js';

export class Transcript {
  /**
   * @param {import('./keyschedule.js').ScheduleHash} hash
   * @param {{ maxBytes?: number }} [opts] transcript buffer cap (default 1 MiB)
   */
  constructor(hash, { maxBytes = 1 << 20 } = {}) {
    hashLength(hash);
    /** @private */
    this._hash = hash;
    /** @private @type {Uint8Array[]} */
    this._chunks = [];
    /** @private */
    this._len = 0;
    /** @private */
    this._maxBytes = maxBytes;
    /** @private @type {Uint8Array | null} */
    this._cached = null;
  }

  get bytesBuffered() {
    return this._len;
  }

  /**
   * Append raw handshake message bytes (including the 4-byte message header).
   * @param {Uint8Array} bytes
   */
  update(bytes) {
    if (bytes.byteLength === 0) return;
    if (this._len + bytes.byteLength > this._maxBytes) {
      throw new TlsError(
        codes.TLS_HANDSHAKE,
        `handshake transcript would exceed ${this._maxBytes} bytes`,
        { buffered: this._len, adding: bytes.byteLength, limit: this._maxBytes },
      );
    }
    this._chunks.push(bytes.slice());
    this._len += bytes.byteLength;
    this._cached = null;
  }

  /**
   * Digest of all messages appended so far (cached until the next update).
   * @returns {Promise<Uint8Array>}
   */
  async hash() {
    if (!this._cached) {
      this._cached = new Uint8Array(
        await crypto.subtle.digest(this._hash, concat(this._chunks, this._len)),
      );
    }
    return this._cached;
  }

  /**
   * Digest of everything appended so far plus `extra`, without appending `extra`.
   * @param {Uint8Array} extra
   * @returns {Promise<Uint8Array>}
   */
  async hashWith(extra) {
    return new Uint8Array(
      await crypto.subtle.digest(
        this._hash,
        concat([...this._chunks, extra], this._len + extra.byteLength),
      ),
    );
  }

  /**
   * HelloRetryRequest transcript substitution (RFC 8446 s4.4.1):
   * `message_hash(0xFE) || uint24 Hash.length || Hash(ClientHello1)`.
   * @returns {Promise<void>}
   */
  async replaceWithMessageHash() {
    const digest = await this.hash();
    this._chunks = [concat([u8(HANDSHAKE_TYPE.message_hash), u24(digest.byteLength), digest])];
    this._len = this._chunks[0].byteLength;
    this._cached = null;
  }
}
