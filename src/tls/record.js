// TLS record layer: framing, fragmentation, reassembly, alerts, key changes, and KeyUpdate.

import {
  ByteReader,
  ByteWriter,
  UnexpectedEofError,
  concat,
  readU16,
  readU24,
} from '../util/bytes.js';
import { TlsError, TlsUnsupportedError, codes, hex8, hex16 } from '../errors.js';
import {
  RECORD_TYPE,
  HANDSHAKE_TYPE,
  ALERT_DESC,
  ALERT_LEVEL,
  MAX_PLAINTEXT,
  MAX_CIPHERTEXT,
  LEGACY_VERSION,
  TLS12,
  TLS13,
  CIPHER,
  CIPHER_PARAMS,
} from './constants.js';
import { createAead } from './aead.js';
import { trafficKeys, nextTrafficSecret } from './keyschedule.js';

const ALERT = Object.fromEntries(Object.entries(ALERT_DESC).map(([n, name]) => [name, +n]));
const RECORD_TYPE_NAME = Object.fromEntries(
  Object.entries(RECORD_TYPE).map(([name, num]) => [num, name]),
);

const MAX_IGNORED_CCS = 8;
const MAX_IGNORED_ALERTS = 4;
const MAX_CONSECUTIVE_EMPTY = 32;
const MAX_SESSION_TICKETS = 16;

const CCS_BODY = Uint8Array.from([0x01]);
const EMPTY = new Uint8Array(0);
const KEY_UPDATE_NOT_REQUESTED = Uint8Array.from([HANDSHAKE_TYPE.key_update, 0, 0, 1, 0]);
const KEY_UPDATE_REQUESTED = Uint8Array.from([HANDSHAKE_TYPE.key_update, 0, 0, 1, 1]);

const typeName = (t) => RECORD_TYPE_NAME[t] ?? hex8(t);

/**
 * Await `promise`, giving up after `ms` for bounded shutdown courtesies.
 * @private
 */
async function withGrace(promise, ms) {
  if (!(ms > 0)) {
    promise.catch(() => {});
    return;
  }
  let timer;
  try {
    await Promise.race([
      promise,
      new Promise((resolve) => {
        timer = setTimeout(resolve, ms);
      }),
    ]);
  } catch {
    /* transport already unusable */
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/**
 * A complete handshake message off the wire (`raw` includes the 4-byte header).
 * @typedef {object} HandshakeMessage
 * @property {number} type
 * @property {Uint8Array} body
 * @property {Uint8Array} raw
 */

/**
 * Keys for one direction: TLS 1.3 traffic `secret` or raw `key`+`iv`.
 * @typedef {{ cipher: number, secret?: Uint8Array, key?: Uint8Array, iv?: Uint8Array }} DirectionKeys
 */

/**
 * One direction's live protection state.
 * @typedef {null | { aead: import('./aead.js').Aead, seq: number, cipher: number,
 *   hash: import('./keyschedule.js').ScheduleHash,
 *   secret: Uint8Array | null }} DirectionState
 */

/**
 * @typedef {object} RecordLayerOptions
 * @property {number} [maxHandshakeMessage] per-message cap (default 128 KiB)
 * @property {number} [maxKeyUpdates] received KeyUpdates cap (default 32)
 * @property {number} [maxSessionTickets] received NewSessionTickets cap (default 16)
 * @property {number} [shutdownGraceMs] courtesy alert/FIN deadline in ms (default 2000)
 * @property {number} [pullBytes] ByteReader BYOB pull size
 * @property {boolean} [allowCompatCcs] whether TLS 1.3 compat CCS is currently legal (default true)
 * @property {null | ((type: number, length: number) => number)} [padding] extra zero bytes per
 *   record, TLS 1.3 only
 * @property {null | ((msg: HandshakeMessage) => void | Promise<void>)} [onPostHandshake]
 *   NewSessionTicket consumer
 * @property {null | { chacha20?: import('./aead.js').AeadOptions['impl'] }} [aeadImpls] injected
 *   AEAD implementations by name
 */

export class RecordLayer {
  /**
   * @param {import('./connect.js').ByteDuplex} duplex ciphertext transport
   * @param {RecordLayerOptions} [opts]
   */
  constructor({ readable, writable }, opts = {}) {
    /** @private */
    this._r = new ByteReader(readable, opts.pullBytes);
    /** @private */
    this._w = new ByteWriter(writable);
    /** @private */
    this._maxHandshakeMessage = opts.maxHandshakeMessage ?? 1 << 17;
    /** @private */
    this._maxKeyUpdates = opts.maxKeyUpdates ?? 32;
    /** @private */
    this._maxSessionTickets = opts.maxSessionTickets ?? MAX_SESSION_TICKETS;
    /** @private */
    this._shutdownGraceMs = opts.shutdownGraceMs ?? 2000;
    /** @private */
    this._padding = opts.padding ?? null;
    /** @private */
    this._onPostHandshake = opts.onPostHandshake ?? null;
    /** @private */
    this._aeadImpls = opts.aeadImpls ?? null;
    /** @private */
    this._allowCompatCcs = opts.allowCompatCcs ?? true;

    /** @private */
    this._version = TLS13;
    /** @private @type {DirectionState} */
    this._send = null;
    /** @private @type {DirectionState} */
    this._recv = null;

    /** @private @type {Uint8Array[]} */
    this._hsChunks = [];
    /** @private */
    this._hsLen = 0;
    /** @private @type {{ type: number, len: number } | null} */
    this._hsHeader = null;

    /** @private */
    this._handshakeComplete = false;
    /** @private */
    this._closedByPeer = false;
    /** @private */
    this._closedLocally = false;
    /** @private @type {TlsError | null} */
    this._fatal = null;
    /** @private */
    this._anyRecordWritten = false;
    /** @private */
    this._reading = false;

    /** @private */
    this._writeChain = Promise.resolve();
    /** @private @type {Uint8Array | null} */
    this._sendScratch = null;

    /** @private */
    this._ignoredCcs = 0;
    /** @private */
    this._ignoredAlerts = 0;
    /** @private */
    this._emptyStreak = 0;
    /** @private */
    this._keyUpdatesReceived = 0;
    /** @private */
    this._sessionTicketsReceived = 0;
  }

  // ------------------------------------------------------------------ configuration

  /**
   * Pin the negotiated version (`TLS12` or `TLS13`) before keys are installed.
   * @param {number} version
   */
  setVersion(version) {
    if (version !== TLS12 && version !== TLS13) {
      throw new TlsUnsupportedError(
        codes.TLS_VERSION_UNSUPPORTED,
        `record layer cannot speak version ${hex16(version)}`,
        { version },
      );
    }
    if (this._send || this._recv) {
      throw new TlsError(codes.CONFIG_INVALID, 'version cannot change after keys are installed');
    }
    this._version = version;
  }

  /**
   * Control whether TLS 1.3 middlebox-compatibility CCS records are accepted mid-handshake.
   * @param {boolean} allow
   */
  setAllowCompatCcs(allow) {
    this._allowCompatCcs = Boolean(allow);
  }

  get version() {
    return this._version;
  }

  get handshakeComplete() {
    return this._handshakeComplete;
  }

  /** Called by the handshake driver after Finished to gate CCS and KeyUpdate. */
  markHandshakeComplete() {
    this._handshakeComplete = true;
  }

  /**
   * Install or replace the NewSessionTicket consumer.
   * @param {null | ((msg: HandshakeMessage) => void | Promise<void>)} fn
   */
  setPostHandshake(fn) {
    this._onPostHandshake = fn;
  }

  // ------------------------------------------------------------------ key management

  /**
   * Install send-direction protection and reset the send sequence counter.
   * @param {DirectionKeys} keys
   * @returns {Promise<void>}
   */
  async setSendKeys({ cipher, secret, key, iv }) {
    this._send = await this._makeState({ cipher, secret, key, iv });
  }

  /**
   * Install receive-direction protection. Refuses if a handshake message spans the key change.
   * @param {DirectionKeys} keys
   * @returns {Promise<void>}
   */
  async setReceiveKeys({ cipher, secret, key, iv }) {
    if (this._hsLen > 0) {
      this._fail(
        codes.TLS_RECORD,
        `a handshake message (${this._hsLen} bytes pending) spans a key change`,
        { pending: this._hsLen },
        ALERT.unexpected_message,
      );
    }
    this._recv = await this._makeState({ cipher, secret, key, iv });
  }

  /**
   * @private
   * @param {DirectionKeys} keys
   * @returns {Promise<NonNullable<DirectionState>>}
   */
  async _makeState({ cipher, secret, key, iv }) {
    const params = CIPHER_PARAMS[cipher];
    if (!params) {
      throw new TlsUnsupportedError(
        codes.TLS_CIPHER_UNSUPPORTED,
        `cipher suite ${hex16(cipher)} has no parameters`,
        { cipher },
      );
    }
    if (secret) {
      if (this._version !== TLS13) {
        throw new TlsError(
          codes.CONFIG_INVALID,
          'traffic secrets are TLS 1.3; TLS 1.2 installs raw key_block slices',
        );
      }
      ({ key, iv } = await trafficKeys(params.hash, secret, params.keyLen, params.ivLen));
    } else if (!key || !iv) {
      throw new TlsError(codes.CONFIG_INVALID, 'keys need either a traffic secret or key+iv');
    }
    const aead = await createAead({
      version: this._version,
      cipher,
      key,
      iv,
      impl: this._implFor(cipher),
    });
    return { aead, seq: 0, cipher, hash: params.hash, secret: secret ?? null };
  }

  /**
   * @private
   * @param {number} cipher
   * @returns {import('./aead.js').AeadOptions['impl'] | null}
   */
  _implFor(cipher) {
    return cipher === CIPHER.TLS_CHACHA20_POLY1305_SHA256 ? (this._aeadImpls?.chacha20 ?? null) : null;
  }

  // ------------------------------------------------------------------ read side

  /**
   * Next handshake message during the handshake phase (or `{ ccs: true }` in TLS 1.2, or `null`
   * on peer `close_notify`).
   * @returns {Promise<HandshakeMessage | { ccs: true } | null>}
   */
  async nextHandshakeMessage() {
    return this._guardedRead(async () => {
      const ev = await this._nextEvent();
      if (ev.kind === 'close') return null;
      if (ev.kind === 'ccs') return { ccs: true };
      if (ev.kind === 'data') {
        this._fail(
          codes.TLS_RECORD,
          'application data received during the handshake',
          { length: ev.bytes.byteLength },
          ALERT.unexpected_message,
        );
      }
      return { type: ev.msgType, body: ev.body, raw: ev.raw };
    });
  }

  /**
   * Next application data chunk, or null at clean close_notify EOF.
   * @returns {Promise<Uint8Array | null>}
   */
  async readAppData() {
    if (!this._handshakeComplete) {
      throw new TlsError(codes.CONFIG_INVALID, 'readAppData before the handshake completed');
    }
    return this._guardedRead(async () => {
      for (;;) {
        const ev = await this._nextEvent();
        if (ev.kind === 'close') return null;
        if (ev.kind === 'data') return ev.bytes;
        if (ev.kind === 'handshake') {
          await this._postHandshakeMessage(ev);
          continue;
        }
        this._fail(
          codes.TLS_RECORD,
          'unexpected change_cipher_spec after the handshake',
          {},
          ALERT.unexpected_message,
        );
      }
    });
  }

  /**
   * @private
   * @template T
   * @param {() => Promise<T>} fn
   * @returns {Promise<T>}
   */
  async _guardedRead(fn) {
    if (this._fatal) throw this._fatal;
    if (this._reading) {
      throw new TlsError(codes.CONFIG_INVALID, 'concurrent reads on one record layer');
    }
    this._reading = true;
    try {
      return await fn();
    } finally {
      this._reading = false;
    }
  }

  /**
   * @private
   * @returns {Promise<{ kind: 'close' } | { kind: 'ccs' } | { kind: 'data', bytes: Uint8Array }
   *   | { kind: 'handshake', msgType: number, body: Uint8Array, raw: Uint8Array }>}
   */
  async _nextEvent() {
    for (;;) {
      const msg = this._takeHandshakeMessage();
      if (msg) return msg;
      const rec = await this._nextPlaintextRecord();
      if (rec === null) return { kind: 'close' };
      const { type, data } = rec;
      if (type === RECORD_TYPE.handshake) {
        if (data.byteLength === 0) {
          this._fail(
            codes.TLS_RECORD,
            'zero-length handshake record',
            {},
            ALERT.unexpected_message,
          );
        }
        this._hsChunks.push(data);
        this._hsLen += data.byteLength;
        continue;
      }
      if (type === RECORD_TYPE.alert) {
        const outcome = this._handleAlert(data);
        if (this._hsLen > 0) {
          this._fail(
            outcome === 'close' ? codes.TLS_TRUNCATED : codes.TLS_RECORD,
            outcome === 'close'
              ? `close_notify received mid-handshake message (${this._hsLen} bytes pending)`
              : `alert interleaved mid-handshake message (${this._hsLen} bytes pending)`,
            { pending: this._hsLen },
            ALERT.unexpected_message,
          );
        }
        if (outcome === 'close') return { kind: 'close' };
        continue;
      }
      if (type === RECORD_TYPE.application_data) {
        if (this._hsLen > 0) {
          this._fail(
            codes.TLS_RECORD,
            `application_data interleaved mid-handshake message (${this._hsLen} bytes pending)`,
            { pending: this._hsLen },
            ALERT.unexpected_message,
          );
        }
        if (data.byteLength === 0) {
          if (++this._emptyStreak > MAX_CONSECUTIVE_EMPTY) {
            this._fail(
              codes.TLS_RECORD,
              `${this._emptyStreak} consecutive empty application_data records`,
              {},
              ALERT.unexpected_message,
            );
          }
          continue;
        }
        this._emptyStreak = 0;
        return { kind: 'data', bytes: data };
      }
      return { kind: 'ccs' };
    }
  }

  /**
   * @private
   * @returns {{ kind: 'handshake', msgType: number, body: Uint8Array, raw: Uint8Array } | null}
   */
  _takeHandshakeMessage() {
    if (this._hsLen < 4) return null;
    if (!this._hsHeader) {
      const four = new Uint8Array(4);
      let o = 0;
      for (const c of this._hsChunks) {
        const n = Math.min(4 - o, c.byteLength);
        four.set(c.subarray(0, n), o);
        o += n;
        if (o === 4) break;
      }
      const len = readU24(four, 1);
      if (len > this._maxHandshakeMessage) {
        this._fail(
          codes.TLS_HANDSHAKE,
          `handshake message type ${four[0]} declares ${len} bytes, over the ${this._maxHandshakeMessage} byte cap`,
          { type: four[0], length: len, limit: this._maxHandshakeMessage },
          ALERT.unexpected_message,
        );
      }
      this._hsHeader = { type: four[0], len };
    }
    const total = 4 + this._hsHeader.len;
    if (this._hsLen < total) return null;
    const all = concat(this._hsChunks, this._hsLen);
    const rest = all.subarray(total);
    this._hsChunks = rest.byteLength ? [rest] : [];
    this._hsLen = rest.byteLength;
    const { type } = this._hsHeader;
    this._hsHeader = null;
    return {
      kind: 'handshake',
      msgType: type,
      body: all.subarray(4, total),
      raw: all.subarray(0, total),
    };
  }

  /**
   * @private
   * @returns {Promise<{ type: number, data: Uint8Array } | null>}
   */
  async _nextPlaintextRecord() {
    for (;;) {
      if (this._closedByPeer) return null;
      let header = this._r.tryTake(5);
      if (header === null) {
        try {
          header = await this._r.readExactly(5, 'record header');
        } catch (e) {
          if (e instanceof UnexpectedEofError) {
            this._fail(
              codes.TLS_TRUNCATED,
              e.detail?.got === 0
                ? 'peer closed the transport without close_notify'
                : `transport ended mid record header (${e.detail?.got} of 5 bytes)`,
              { got: e.detail?.got },
            );
          }
          throw e;
        }
      }
      const type = header[0];
      const length = readU16(header, 3);
      if (
        type !== RECORD_TYPE.change_cipher_spec &&
        type !== RECORD_TYPE.alert &&
        type !== RECORD_TYPE.handshake &&
        type !== RECORD_TYPE.application_data
      ) {
        this._fail(codes.TLS_RECORD, `unknown record type ${hex8(type)}`, { type }, ALERT.unexpected_message);
      }
      const limit = this._recv ? MAX_CIPHERTEXT : MAX_PLAINTEXT;
      if (length > limit) {
        this._fail(
          codes.TLS_RECORD,
          `record length ${length} exceeds ${limit}`,
          { type, length, limit },
          ALERT.record_overflow,
        );
      }
      let body = length === 0 ? EMPTY : this._r.tryTake(length);
      if (body === null) {
        try {
          body = await this._r.readExactly(length, `${typeName(type)} record body`);
        } catch (e) {
          if (e instanceof UnexpectedEofError) {
            this._fail(
              codes.TLS_TRUNCATED,
              `transport ended mid record: got ${e.detail?.got} of ${length} body bytes`,
              { type, length, got: e.detail?.got },
            );
          }
          throw e;
        }
      }

      if (type === RECORD_TYPE.change_cipher_spec) {
        if (length !== 1 || body[0] !== 0x01) {
          this._fail(
            codes.TLS_RECORD,
            `change_cipher_spec must be exactly one 0x01 byte, got ${length} byte(s)` +
              (length >= 1 ? ` starting ${hex8(body[0])}` : ''),
            { length },
            ALERT.unexpected_message,
          );
        }
        if (this._hsLen > 0) {
          this._fail(
            codes.TLS_RECORD,
            `change_cipher_spec interleaved mid-handshake message (${this._hsLen} bytes pending)`,
            { pending: this._hsLen },
            ALERT.unexpected_message,
          );
        }
        if (this._version === TLS12) {
          if (this._recv) {
            this._fail(
              codes.TLS_RECORD,
              'change_cipher_spec after keys were installed',
              {},
              ALERT.unexpected_message,
            );
          }
          return { type, data: body };
        }
        if (this._handshakeComplete) {
          this._fail(
            codes.TLS_RECORD,
            'change_cipher_spec after handshake completion',
            {},
            ALERT.unexpected_message,
          );
        }
        if (!this._allowCompatCcs) {
          this._fail(
            codes.TLS_RECORD,
            'change_cipher_spec before ServerHello',
            {},
            ALERT.unexpected_message,
          );
        }
        if (++this._ignoredCcs > MAX_IGNORED_CCS) {
          this._fail(
            codes.TLS_RECORD,
            `${this._ignoredCcs} change_cipher_spec records`,
            {},
            ALERT.unexpected_message,
          );
        }
        continue;
      }

      if (!this._recv) {
        if (type === RECORD_TYPE.application_data) {
          this._fail(
            codes.TLS_RECORD,
            'plaintext application_data record before encryption started',
            { length },
            ALERT.unexpected_message,
          );
        }
        return { type, data: body };
      }

      if (this._version === TLS13 && type !== RECORD_TYPE.application_data) {
        this._fail(
          codes.TLS_RECORD,
          `plaintext ${typeName(type)} record after encryption started`,
          { type },
          ALERT.unexpected_message,
        );
      }
      let opened;
      try {
        opened = await this._recv.aead.decrypt(this._recv.seq, body, header);
      } catch (e) {
        if (e instanceof TlsError && !this._fatal) {
          this._fatal = e;
          const desc = ALERT[/** @type {string} */ (e.detail?.alert)] ?? ALERT.bad_record_mac;
          this._sendAlertBestEffort(desc);
        }
        throw e;
      }
      this._recv.seq++;
      if (this._version === TLS13) {
        const t = opened.type;
        if (
          t !== RECORD_TYPE.alert &&
          t !== RECORD_TYPE.handshake &&
          t !== RECORD_TYPE.application_data
        ) {
          this._fail(
            codes.TLS_RECORD,
            `forbidden inner content type ${hex8(t)}`,
            { type: t },
            ALERT.unexpected_message,
          );
        }
        return { type: t, data: opened.plaintext };
      }
      return { type, data: opened.plaintext };
    }
  }

  /**
   * @private
   * @param {Uint8Array} data
   * @returns {'close' | 'ignored'}
   */
  _handleAlert(data) {
    if (data.byteLength !== 2) {
      this._fail(
        codes.TLS_RECORD,
        `alert record of ${data.byteLength} bytes (must be exactly 2)`,
        { length: data.byteLength },
        ALERT.decode_error,
      );
    }
    const [level, desc] = data;
    const name = ALERT_DESC[desc] ?? `unknown_${desc}`;
    if (desc === ALERT.close_notify) {
      this._closedByPeer = true;
      return 'close';
    }
    const ignorable =
      this._version === TLS13 ? desc === ALERT.user_canceled : level === ALERT_LEVEL.warning;
    if (ignorable) {
      if (++this._ignoredAlerts > MAX_IGNORED_ALERTS) {
        this._fail(
          codes.TLS_RECORD,
          `peer sent ${this._ignoredAlerts} warning alerts`,
          {},
          ALERT.unexpected_message,
        );
      }
      return 'ignored';
    }
    const err = new TlsError(codes.TLS_ALERT, `peer sent fatal alert: ${name} (${desc})`, {
      level,
      description: desc,
      name,
    });
    this._fatal = err;
    throw err;
  }

  /**
   * @private
   * @param {{ msgType: number, body: Uint8Array, raw: Uint8Array }} msg
   */
  async _postHandshakeMessage({ msgType, body, raw }) {
    if (this._version === TLS13 && msgType === HANDSHAKE_TYPE.key_update) {
      if (++this._keyUpdatesReceived > this._maxKeyUpdates) {
        this._fail(
          codes.TLS_RECORD,
          `peer sent ${this._keyUpdatesReceived} KeyUpdates, over the ${this._maxKeyUpdates} cap`,
          { count: this._keyUpdatesReceived },
          ALERT.unexpected_message,
        );
      }
      if (body.byteLength !== 1 || body[0] > 1) {
        this._fail(
          codes.TLS_HANDSHAKE,
          `malformed KeyUpdate: ${body.byteLength} byte body` +
            (body.byteLength >= 1 ? `, request ${hex8(body[0])}` : ''),
          {},
          ALERT.illegal_parameter,
        );
      }
      const r = this._recv;
      if (!r?.secret) {
        this._fail(
          codes.TLS_RECORD,
          'KeyUpdate but receive keys are not rotatable',
          {},
          ALERT.unexpected_message,
        );
      }
      await this.setReceiveKeys({
        cipher: r.cipher,
        secret: await nextTrafficSecret(r.hash, r.secret),
      });
      if (body[0] === 1) {
        this._enqueueWrite(async () => {
          await this._emit(RECORD_TYPE.handshake, KEY_UPDATE_NOT_REQUESTED);
          await this._rotateSend();
        }).catch(() => {});
      }
      return;
    }
    if (this._version === TLS13 && msgType === HANDSHAKE_TYPE.new_session_ticket) {
      if (++this._sessionTicketsReceived > this._maxSessionTickets) {
        this._fail(
          codes.TLS_HANDSHAKE,
          `peer sent ${this._sessionTicketsReceived} NewSessionTickets, over the ${this._maxSessionTickets} cap`,
          { count: this._sessionTicketsReceived },
          ALERT.unexpected_message,
        );
      }
      if (this._onPostHandshake) {
        try {
          await this._onPostHandshake({ type: msgType, body, raw });
        } catch (e) {
          if (!this._fatal) {
            this._fatal =
              e instanceof TlsError
                ? e
                : new TlsError(codes.TLS_HANDSHAKE, `post-handshake handler failed: ${e?.message ?? e}`);
            this._sendAlertBestEffort(ALERT.decode_error);
          }
          throw e;
        }
      }
      return;
    }
    this._fail(
      codes.TLS_HANDSHAKE,
      `unexpected post-handshake message type ${msgType}`,
      { type: msgType },
      ALERT.unexpected_message,
    );
  }

  // ------------------------------------------------------------------ write side

  /**
   * Write one or more complete handshake messages, coalescing and fragmenting at 2^14.
   * @param {Uint8Array | Uint8Array[]} messages
   */
  async writeHandshake(messages) {
    const bytes = Array.isArray(messages) ? concat(messages) : messages;
    if (bytes.byteLength === 0) {
      throw new TlsError(codes.CONFIG_INVALID, 'refusing to write a zero-length handshake record');
    }
    await this._writeFragmented(RECORD_TYPE.handshake, bytes);
  }

  /**
   * Write application data, fragmented to MAX_PLAINTEXT.
   * @param {Uint8Array} bytes
   * @returns {Promise<void>}
   */
  async writeAppData(bytes) {
    if (!this._send) {
      throw new TlsError(codes.CONFIG_INVALID, 'writeAppData before send keys were installed');
    }
    await this._writeFragmented(RECORD_TYPE.application_data, bytes);
  }

  /** Write the one-byte plaintext ChangeCipherSpec record. */
  async writeChangeCipherSpec() {
    this._assertWritable();
    await this._enqueueWrite(() => this._writeRecord(RECORD_TYPE.change_cipher_spec, CCS_BODY));
  }

  /**
   * Initiate a TLS 1.3 KeyUpdate and rotate our send keys.
   * @param {{ requestPeer?: boolean }} [opts]
   * @returns {Promise<void>}
   */
  async updateKeys({ requestPeer = false } = {}) {
    if (this._version !== TLS13 || !this._handshakeComplete || !this._send?.secret) {
      throw new TlsError(
        codes.CONFIG_INVALID,
        'KeyUpdate needs a completed TLS 1.3 handshake with secret-based keys',
      );
    }
    this._assertWritable();
    await this._enqueueWrite(async () => {
      await this._emit(
        RECORD_TYPE.handshake,
        requestPeer ? KEY_UPDATE_REQUESTED : KEY_UPDATE_NOT_REQUESTED,
      );
      await this._rotateSend();
    });
  }

  /**
   * @param {number} level `ALERT_LEVEL.warning` (1) or `ALERT_LEVEL.fatal` (2)
   * @param {number} desc alert description byte
   * @returns {Promise<void>}
   */
  async sendAlert(level, desc) {
    this._assertWritable();
    await this._enqueueWrite(() =>
      this._emit(RECORD_TYPE.alert, Uint8Array.from([level & 0xff, desc & 0xff])),
    );
  }

  /** Clean shutdown: close_notify, then close the transport write side. */
  async close() {
    await this._shutdown(ALERT_LEVEL.warning, ALERT.close_notify);
  }

  /**
   * Bounded shutdown: send courtesy alert + close transport within `_shutdownGraceMs`.
   * @private
   * @param {number} level
   * @param {number} desc
   */
  async _shutdown(level, desc) {
    const sendAlert = !this._closedLocally;
    this._closedLocally = true;
    const task = this._enqueueWrite(async () => {
      if (sendAlert) {
        try {
          await this._emit(RECORD_TYPE.alert, Uint8Array.from([level & 0xff, desc & 0xff]));
        } catch {
          /* peer may already be gone */
        }
      }
      await this._w.close();
    });
    await withGrace(task, this._shutdownGraceMs);
  }

  /**
   * Abort: send a fatal alert naming why, then close.
   * @param {number} [desc]
   * @returns {Promise<void>}
   */
  async abort(desc = ALERT.internal_error) {
    await this._shutdown(ALERT_LEVEL.fatal, desc);
  }

  /**
   * Application-data face of the connection as a lazy {readable, writable} pair.
   * @returns {import('./connect.js').ByteDuplex}
   */
  plaintextDuplex() {
    const self = this;
    return {
      readable: new ReadableStream(
        {
          async pull(controller) {
            const bytes = await self.readAppData();
            if (bytes === null) controller.close();
            else controller.enqueue(bytes);
          },
          cancel() {
            return self._r.cancel();
          },
        },
        { highWaterMark: 0 },
      ),
      writable: new WritableStream({
        write(chunk) {
          return self.writeAppData(chunk);
        },
        close() {
          return self.close();
        },
        abort() {
          return self.abort(ALERT.internal_error);
        },
      }),
    };
  }

  // ------------------------------------------------------------------ write internals

  /** @private */
  _assertWritable() {
    if (this._fatal) throw this._fatal;
    if (this._closedLocally) {
      throw new TlsError(codes.CONFIG_INVALID, 'write after close_notify or a fatal alert');
    }
  }

  /**
   * @private
   * @template T
   * @param {() => Promise<T>} fn
   * @returns {Promise<T>}
   */
  _enqueueWrite(fn) {
    const task = this._writeChain.then(fn);
    this._writeChain = task.then(() => undefined, () => undefined);
    return task;
  }

  /**
   * @private
   * @param {number} type
   * @param {Uint8Array} bytes
   */
  async _writeFragmented(type, bytes) {
    this._assertWritable();
    await this._enqueueWrite(async () => {
      if (bytes.byteLength === 0) {
        await this._emit(type, bytes);
        return;
      }
      for (let o = 0; o < bytes.byteLength; o += MAX_PLAINTEXT) {
        await this._emit(type, bytes.subarray(o, Math.min(o + MAX_PLAINTEXT, bytes.byteLength)));
      }
    });
  }

  /**
   * Encrypt-and-frame one fragment. Runs exclusively inside the serialized write chain.
   * @private
   * @param {number} type
   * @param {Uint8Array} chunk
   */
  async _emit(type, chunk) {
    if (!this._send) {
      await this._writeRecord(type, chunk);
      return;
    }
    let padding = 0;
    if (this._padding && this._version === TLS13) {
      padding = this._padding(type, chunk.byteLength);
      if (!Number.isInteger(padding) || padding < 0) {
        throw new TlsError(
          codes.CONFIG_INVALID,
          `padding policy returned ${padding}, not a non-negative integer`,
        );
      }
    }
    const state = this._send;
    const seq = state.seq;
    state.seq = seq + 1;
    let scratch;
    if (this._version === TLS13) {
      const need = Math.min(MAX_PLAINTEXT, chunk.byteLength + padding) + 1;
      if (!this._sendScratch || this._sendScratch.byteLength < need) {
        this._sendScratch = new Uint8Array(Math.min(MAX_PLAINTEXT + 1, Math.max(2048, need)));
      }
      scratch = this._sendScratch;
    }
    const body = await state.aead.encrypt(seq, type, chunk, { padding, scratch });
    const outer = this._version === TLS13 ? RECORD_TYPE.application_data : type;
    await this._writeRecord(outer, body);
  }

  /**
   * Frame one record with its 5-byte header in a single buffer allocation.
   * @private
   * @param {number} type
   * @param {Uint8Array} body
   */
  async _writeRecord(type, body) {
    const version =
      !this._anyRecordWritten && type === RECORD_TYPE.handshake && !this._send
        ? 0x0301
        : LEGACY_VERSION;
    this._anyRecordWritten = true;
    const len = body.byteLength;
    const frame = new Uint8Array(5 + len);
    frame[0] = type;
    frame[1] = version >>> 8;
    frame[2] = version & 0xff;
    frame[3] = len >>> 8;
    frame[4] = len & 0xff;
    frame.set(body, 5);
    await this._w.write(frame);
  }

  /** @private */
  async _rotateSend() {
    const s = this._send;
    const secret = await nextTrafficSecret(s.hash, s.secret);
    const params = CIPHER_PARAMS[s.cipher];
    const { key, iv } = await trafficKeys(params.hash, secret, params.keyLen, params.ivLen);
    const aead = await createAead({
      version: this._version,
      cipher: s.cipher,
      key,
      iv,
      impl: this._implFor(s.cipher),
    });
    this._send = { aead, seq: 0, cipher: s.cipher, hash: s.hash, secret };
  }

  // ------------------------------------------------------------------ failure plumbing

  /**
   * Record the first fatal error, send a best-effort alert, and throw.
   * @private
   * @param {string} code
   * @param {string} message
   * @param {Record<string, unknown>} [detail]
   * @param {number} [alertDesc]
   * @returns {never}
   */
  _fail(code, message, detail, alertDesc) {
    const err = new TlsError(code, message, detail);
    if (!this._fatal) {
      this._fatal = err;
      if (alertDesc !== undefined) this._sendAlertBestEffort(alertDesc);
    }
    throw err;
  }

  /**
   * @private
   * @param {number} desc
   */
  _sendAlertBestEffort(desc) {
    if (this._closedLocally) return;
    this._closedLocally = true;
    this._enqueueWrite(async () => {
      await this._emit(RECORD_TYPE.alert, Uint8Array.from([ALERT_LEVEL.fatal, desc]));
      await this._w.close();
    }).catch(() => {});
  }
}
