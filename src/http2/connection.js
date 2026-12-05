// HTTP/2 multiplexing connection engine (RFC 9113).

import { Http2Error, LimitError, codes } from '../errors.js';
import { ByteReader, ByteWriter, concat, deferred, quietClose } from '../util/bytes.js';
import { FIELD_VALUE_RE, parseContentLength } from '../http1/grammar.js';
import {
  CLIENT_CONNECTION_WINDOW,
  CLIENT_INITIAL_WINDOW_SIZE,
  CLIENT_MAX_CONCURRENT_STREAMS,
  CONNECTION_PREFACE,
  DEFAULT_INITIAL_WINDOW,
  DEFAULT_MAX_FRAME_SIZE,
  FLAG,
  FRAME,
  H2_ERROR,
  H2_ERROR_NAME,
  MAX_ALLOWED_FRAME_SIZE,
  MAX_WINDOW,
  PSEUDO_HEADER_ORDER,
  SETTINGS,
} from './constants.js';
import {
  continuationFrame,
  dataFrame,
  goawayFrame,
  headersBlockFragment,
  headersFrame,
  parseGoaway,
  parseRstStream,
  parseSettings,
  parseWindowUpdate,
  pingFrame,
  readFrame,
  rstStreamFrame,
  settingsFrame,
  stripPadding,
  windowUpdateFrame,
} from './frames.js';
import { DEFAULT_HEADER_TABLE_SIZE, HpackDecoder, encodeHeaderBlock } from './hpack.js';

const FORBIDDEN_H2_HEADERS = new Set([
  'connection',
  'proxy-connection',
  'keep-alive',
  'transfer-encoding',
  'upgrade',
]);

// Strict lowercase RFC 9110 token for HTTP/2 field names (RFC 9113 §8.2.1).
const H2_TOKEN_RE = /^[a-z0-9!#$%&'*+\-.^_`|~]+$/;

// Per-fragment overhead charged against maxHeaderBlockBytes to stop zero-length CONTINUATION floods.
const HEADER_FRAGMENT_OVERHEAD = 256;

// Cap on queued peer-triggered PING/SETTINGS ACK writes (mitigates CVE-2019-9512/9515).
const MAX_PENDING_CONTROL_FRAMES = 64;

// Cap on consecutive 1xx informational responses per stream.
const MAX_INTERIM_RESPONSES = 8;

/** @private */
function makeDeferred() {
  const d = deferred();
  d.promise.catch(() => {});
  return { promise: d.promise, resolve: d.resolve, reject: d.reject, settled: false };
}

/** @private */
function goawayCodeFor(err) {
  if (!err) return H2_ERROR.NO_ERROR;
  switch (err.code) {
    case codes.HTTP2_FRAME_SIZE:
      return H2_ERROR.FRAME_SIZE_ERROR;
    case codes.HTTP2_FLOW_CONTROL:
      return H2_ERROR.FLOW_CONTROL_ERROR;
    case codes.HTTP2_COMPRESSION:
      return H2_ERROR.COMPRESSION_ERROR;
    case codes.HTTP2_STREAM_CLOSED:
      return H2_ERROR.STREAM_CLOSED;
    default:
      return H2_ERROR.PROTOCOL_ERROR;
  }
}

/**
 * @typedef {ReadableStream<Uint8Array> & { completed: Promise<boolean>,
 *   trailers: Promise<Headers | null> }} BodyStream
 */

/**
 * @typedef {object} Http2ResponseHead
 * @property {number} status
 * @property {string} statusText
 * @property {Headers} headers
 * @property {string[]} setCookie
 * @property {'2'} httpVersion
 * @property {BodyStream} body
 */

/** Raised when a stream was provably not processed by the peer and may be retried safely. */
export class Http2Retryable extends Http2Error {}

/**
 * @typedef {object} Http2ConnectionOptions
 * @property {import('../transport.js').ConnectionInfo} [info]
 * @property {number} [initialWindowSize]
 * @property {number} [connectionWindow]
 * @property {number} [maxConcurrentStreams]
 * @property {number} [maxHeaderTableSize]
 * @property {number} [maxFrameSize]
 * @property {number} [maxHeaderListSize]
 * @property {string[]} [pseudoHeaderOrder]
 * @property {Record<string, 'incremental'|'without'|'never'>} [hpackIndexing]
 * @property {Array<[number, number]>} [settings]
 * @property {{ exclusive?: boolean, streamDependency?: number, weight: number } | null} [headersPriority]
 * @property {number} [maxHeaderBlockBytes]
 * @property {(goaway: { lastStreamId: number, errorCode: number }) => void} [onDrain]
 * @property {(err: Error | null) => void} [onClose]
 */

export class Http2Connection {
  /**
   * @param {{ readable?: ReadableStream<Uint8Array>, writable?: WritableStream<Uint8Array>,
   *   record?: import('../tls/record.js').RecordLayer, close?: () => unknown }} duplex
   * @param {Http2ConnectionOptions} [opts]
   */
  constructor(duplex, opts = {}) {
    /** @private */
    this._record = duplex.record ?? null;
    /** @private */
    this._reader = this._record
      ? new ByteReader({ pull: () => this._record.readAppData() })
      : new ByteReader(/** @type {ReadableStream<Uint8Array>} */ (duplex.readable));
    /** @private */
    this._writer = this._record
      ? null
      : new ByteWriter(/** @type {WritableStream<Uint8Array>} */ (duplex.writable));
    /** @private */
    this._transport = duplex;
    this.info = opts.info ?? null;

    // Repeated settings are applied in order: last value wins (RFC 9113 §6.5).
    let advertisedInitialWindow;
    let advertisedHeaderTableSize;
    let advertisedMaxFrameSize;
    for (const [id, value] of opts.settings ?? []) {
      if (id === SETTINGS.INITIAL_WINDOW_SIZE) advertisedInitialWindow = value;
      else if (id === SETTINGS.HEADER_TABLE_SIZE) advertisedHeaderTableSize = value;
      else if (id === SETTINGS.MAX_FRAME_SIZE) advertisedMaxFrameSize = value;
    }

    /** @private */
    this._ourInitialWindow = opts.initialWindowSize ?? advertisedInitialWindow ?? CLIENT_INITIAL_WINDOW_SIZE;
    /** @private */
    this._ourConnWindow = opts.connectionWindow ?? CLIENT_CONNECTION_WINDOW;
    /** @private */
    this._ourMaxConcurrent = opts.maxConcurrentStreams ?? CLIENT_MAX_CONCURRENT_STREAMS;
    /** @private */
    this._ourHeaderTableSize =
      opts.maxHeaderTableSize ?? advertisedHeaderTableSize ?? DEFAULT_HEADER_TABLE_SIZE;
    /** @private */
    this._ourMaxFrameSize = opts.maxFrameSize ?? advertisedMaxFrameSize ?? DEFAULT_MAX_FRAME_SIZE;

    /** @private */
    this._peerInitialWindow = DEFAULT_INITIAL_WINDOW;
    /** @private */
    this._peerMaxFrameSize = DEFAULT_MAX_FRAME_SIZE;
    /** @private */
    this._peerMaxConcurrent = Infinity;
    /** @private */
    this._peerHeaderTableSize = DEFAULT_HEADER_TABLE_SIZE;
    /** @private */
    this._ackedPeerTableSize = DEFAULT_HEADER_TABLE_SIZE;
    /** @private @type {number | null} */
    this._minPeerTableSize = null;

    /** @private */
    this._connRecvWindow = DEFAULT_INITIAL_WINDOW;
    /** @private */
    this._connConsumed = 0;
    /** @private */
    this._connSendWindow = DEFAULT_INITIAL_WINDOW;
    /** @private @type {Array<() => void>} */
    this._connSendWaiters = [];

    /** @private */
    this._decoder = new HpackDecoder({
      maxTableSize: this._ourHeaderTableSize,
      maxHeaderListSize: opts.maxHeaderListSize,
    });

    /** @private @type {Map<number, object>} */
    this._streams = new Map();
    /** @private */
    this._nextStreamId = 1;
    /** @private */
    this._lastPeerStreamId = 0;

    /** @private */
    this._continuation = null;
    /** @private */
    this._maxHeaderBlockBytes = opts.maxHeaderBlockBytes ?? 262144;
    /** @private */
    this._settingsFlight = opts.settings ?? null;
    /** @private */
    this._pseudoHeaderOrder = opts.pseudoHeaderOrder ?? null;
    /** @private */
    this._hpackIndexing = opts.hpackIndexing ?? null;
    /** @private */
    this._headersPriority = opts.headersPriority ?? null;
    /** @private */
    this._expectFirstSettings = true;

    /** @private @type {Error | null} */
    this._fatal = null;
    /** @private @type {{ lastStreamId: number, errorCode: number } | null} */
    this._goaway = null;
    /** @private */
    this._closed = false;
    /** @private */
    this._onDrain = opts.onDrain ?? null;
    /** @private */
    this._onClose = opts.onClose ?? null;
    /** @private */
    this._writeChain = Promise.resolve();
    /** @private */
    this._pendingControlFrames = 0;

    this._sendPreface();
    this._readLoop().catch((err) => this._die(err));
  }

  /** Whether a new request may be dispatched onto this connection right now. */
  canDispatch() {
    return (
      !this._fatal &&
      !this._closed &&
      !this._goaway &&
      this._streams.size < this._peerMaxConcurrent &&
      this._nextStreamId <= 0x7fffffff
    );
  }

  get activeStreams() {
    return this._streams.size;
  }

  // ------------------------------------------------------------------ preface / writing

  /** @private */
  _sendPreface() {
    const settings = settingsFrame(
      this._settingsFlight ?? [
        [SETTINGS.MAX_CONCURRENT_STREAMS, this._ourMaxConcurrent],
        [SETTINGS.INITIAL_WINDOW_SIZE, this._ourInitialWindow],
        [SETTINGS.ENABLE_PUSH, 0],
      ],
    );
    const inc = this._ourConnWindow - DEFAULT_INITIAL_WINDOW;
    const flight =
      inc > 0
        ? concat([CONNECTION_PREFACE, settings, windowUpdateFrame(0, inc)])
        : concat([CONNECTION_PREFACE, settings]);
    this._connRecvWindow = this._ourConnWindow;
    this._write(flight).catch(() => {});
  }

  /** @private */
  _write(bytes, fatalOnError = true) {
    const task = this._writeChain.then(() =>
      this._record ? this._record.writeAppData(bytes) : this._writer.write(bytes),
    );
    this._writeChain = task.then(
      () => undefined,
      (err) => {
        if (fatalOnError && !this._fatal && !this._closed) {
          this._die(
            err instanceof Http2Error
              ? err
              : new Http2Error(codes.HTTP2_PROTOCOL, `HTTP/2 write failed: ${err?.message ?? err}`),
            H2_ERROR.INTERNAL_ERROR,
          );
        }
      },
    );
    return task;
  }

  /** @private */
  _writeControl(bytes) {
    if (this._pendingControlFrames >= MAX_PENDING_CONTROL_FRAMES) {
      this._die(
        new Http2Error(
          codes.HTTP2_PROTOCOL,
          `queued control frames exceeded limit (${MAX_PENDING_CONTROL_FRAMES})`,
          { limit: MAX_PENDING_CONTROL_FRAMES },
        ),
        H2_ERROR.ENHANCE_YOUR_CALM,
      );
      return;
    }
    this._pendingControlFrames++;
    this._write(bytes).then(
      () => {
        this._pendingControlFrames--;
      },
      () => {
        this._pendingControlFrames--;
      },
    );
  }

  // ------------------------------------------------------------------ request

  /**
   * Open a stream and send a request, resolving on the first non-1xx response HEADERS.
   * @param {object} req
   * @param {string} req.method
   * @param {string} req.scheme
   * @param {string} req.authority
   * @param {string} req.path
   * @param {Array<[string, string]>} req.headers
   * @param {Uint8Array | null} [req.body]
   * @param {AbortSignal} [req.signal]
   * @param {number} [req.maxBodyBytes]
   * @param {import('../util/deadline.js').DeadlineController | null} [req.deadlines]
   * @param {{ maxBodyBytes?: number }} [opts]
   * @returns {Promise<Http2ResponseHead>}
   */
  request({ method, scheme, authority, path, headers, body, signal, maxBodyBytes, deadlines }, opts) {
    if (this._fatal) throw this._fatal;
    if (this._closed) throw new Http2Error(codes.HTTP2_PROTOCOL, 'connection is closed');
    if (this._goaway) {
      throw new Http2Retryable(
        codes.HTTP2_GOAWAY,
        'connection is going away; this stream was never opened',
        { lastStreamId: this._goaway.lastStreamId },
      );
    }
    if (this._nextStreamId > 0x7fffffff) {
      throw new Http2Retryable(
        codes.HTTP2_PROTOCOL,
        'HTTP/2 stream identifier space exhausted; open a fresh connection',
      );
    }
    if (this._streams.size >= this._peerMaxConcurrent) {
      throw new Http2Retryable(
        codes.HTTP2_STREAM_STATE,
        `at the peer's SETTINGS_MAX_CONCURRENT_STREAMS (${this._peerMaxConcurrent})`,
        { limit: this._peerMaxConcurrent },
      );
    }
    const id = this._nextStreamId;
    this._nextStreamId += 2;
    const bodyLimit = maxBodyBytes ?? opts?.maxBodyBytes ?? Infinity;

    const stream = this._createStream(id, method, bodyLimit, deadlines ?? null);
    if (signal) {
      if (signal.aborted) {
        this._resetStream(
          stream,
          H2_ERROR.CANCEL,
          signal.reason ?? new Http2Error(codes.HTTP2_PROTOCOL, 'aborted'),
        );
        return stream.head.promise;
      }
      const onAbort = () => {
        if (!stream.closed) {
          this._resetStream(
            stream,
            H2_ERROR.CANCEL,
            signal.reason ?? new Http2Error(codes.HTTP2_PROTOCOL, 'aborted'),
          );
        }
      };
      stream._abortSignal = signal;
      stream._onAbort = onAbort;
      signal.addEventListener('abort', onAbort, { once: true });
    }
    const hasBody = body != null && body.byteLength > 0;

    const fields = buildRequestFields(
      { method, scheme, authority, path, headers },
      { pseudoHeaderOrder: this._pseudoHeaderOrder, hpackIndexing: this._hpackIndexing },
    );

    let tableSizeUpdates;
    if (this._minPeerTableSize !== null) {
      tableSizeUpdates =
        this._minPeerTableSize < this._peerHeaderTableSize
          ? [this._minPeerTableSize, this._peerHeaderTableSize]
          : [this._peerHeaderTableSize];
      this._ackedPeerTableSize = this._peerHeaderTableSize;
      this._minPeerTableSize = null;
    }

    const block = encodeHeaderBlock(fields, tableSizeUpdates ? { tableSizeUpdates } : undefined);
    this._sendHeaderBlock(id, block, !hasBody);
    stream.localEnded = !hasBody;

    if (hasBody) {
      this._sendBody(id, body, stream).catch((err) => this._failStream(stream, err));
    }
    return stream.head.promise;
  }

  /** @private */
  _createStream(id, method = 'GET', maxBodyBytes = Infinity, deadlines = null) {
    const stream = {
      id,
      method,
      status: 0,
      maxBodyBytes,
      deadlines,
      interimCount: 0,
      head: makeDeferred(),
      responseReceived: false,
      recvQueue: [],
      recvHead: 0,
      recvQueuedBytes: 0,
      recvEnded: false,
      declaredLength: null,
      receivedLength: 0,
      bodyError: null,
      pullWaiter: null,
      completed: makeDeferred(),
      trailers: makeDeferred(),
      trailerFields: null,
      recvWindow: this._ourInitialWindow,
      recvConsumed: 0,
      sendWindow: this._peerInitialWindow,
      sendWaiters: [],
      localEnded: false,
      cancelled: false,
      closed: false,
      rstSent: false,
      _abortSignal: null,
      _onAbort: null,
    };
    stream.body = this._makeBodyStream(stream);
    this._streams.set(id, stream);
    return stream;
  }

  /** @private */
  _sendHeaderBlock(streamId, block, endStream) {
    const max = this._peerMaxFrameSize;
    const priority = this._headersPriority;
    const firstMax = priority ? max - 5 : max;
    if (block.length <= firstMax) {
      this._write(headersFrame(streamId, block, { endStream, endHeaders: true, priority })).catch(
        () => {},
      );
      return;
    }
    const frames = [
      headersFrame(streamId, block.subarray(0, firstMax), {
        endStream,
        endHeaders: false,
        priority,
      }),
    ];
    let o = firstMax;
    while (o < block.length) {
      const chunk = block.subarray(o, Math.min(o + max, block.length));
      o += chunk.length;
      frames.push(continuationFrame(streamId, chunk, o >= block.length));
    }
    this._write(concat(frames)).catch(() => {});
  }

  /** @private */
  async _sendBody(streamId, body, stream) {
    let offset = 0;
    while (offset < body.byteLength) {
      if (stream.closed || stream.cancelled) return;
      const room = Math.min(stream.sendWindow, this._connSendWindow);
      if (room <= 0) {
        await this._awaitSendWindow(stream);
        continue;
      }
      const n = Math.min(room, this._peerMaxFrameSize, body.byteLength - offset);
      const slice = body.subarray(offset, offset + n);
      offset += n;
      stream.sendWindow -= n;
      this._connSendWindow -= n;
      const end = offset >= body.byteLength;
      await this._write(dataFrame(streamId, slice, end));
      if (end) {
        stream.localEnded = true;
        this._maybeCloseStream(stream);
      }
    }
  }

  /** @private */
  _awaitSendWindow(stream) {
    if (this._fatal) return Promise.reject(this._fatal);
    return new Promise((resolve) => {
      let done = false;
      const wake = () => {
        if (done) return;
        done = true;
        const si = stream.sendWaiters.indexOf(wake);
        if (si !== -1) stream.sendWaiters.splice(si, 1);
        const ci = this._connSendWaiters.indexOf(wake);
        if (ci !== -1) this._connSendWaiters.splice(ci, 1);
        resolve();
      };
      if (stream.sendWindow <= 0) stream.sendWaiters.push(wake);
      if (this._connSendWindow <= 0) this._connSendWaiters.push(wake);
      if (stream.sendWindow > 0 && this._connSendWindow > 0) wake();
    });
  }

  /** @private */
  _wakeSendWaiters(stream) {
    const wakeAll = (list) => {
      const waiters = list.splice(0);
      for (const w of waiters) w();
    };
    if (stream) {
      if (stream.closed || this._fatal || (stream.sendWindow > 0 && this._connSendWindow > 0)) {
        wakeAll(stream.sendWaiters);
      }
    } else if (this._fatal || this._closed || this._connSendWindow > 0) {
      wakeAll(this._connSendWaiters);
    }
  }

  // ------------------------------------------------------------------ body stream / receive FC

  /** @private */
  _makeBodyStream(stream) {
    const self = this;
    const rs = new ReadableStream(
      {
        async pull(controller) {
          for (;;) {
            if (stream.recvHead < stream.recvQueue.length) {
              const chunk = stream.recvQueue[stream.recvHead];
              stream.recvQueue[stream.recvHead] = null;
              stream.recvHead++;
              stream.recvQueuedBytes -= chunk.byteLength;
              if (stream.recvHead === stream.recvQueue.length) {
                stream.recvQueue.length = 0;
                stream.recvHead = 0;
              } else if (stream.recvHead >= 32 && stream.recvHead * 2 >= stream.recvQueue.length) {
                stream.recvQueue = stream.recvQueue.slice(stream.recvHead);
                stream.recvHead = 0;
              }
              stream.deadlines?.touch();
              controller.enqueue(chunk);
              self._consumeStream(stream, chunk.byteLength);
              return;
            }
            if (stream.bodyError) {
              stream.deadlines?.dispose();
              controller.error(stream.bodyError);
              self._settleReject(stream.completed, stream.bodyError);
              return;
            }
            if (stream.recvEnded) {
              stream.deadlines?.dispose();
              controller.close();
              self._settleResolve(stream.completed, true);
              self._settleResolve(stream.trailers, stream.trailerFields);
              return;
            }
            await new Promise((resolve) => {
              stream.pullWaiter = resolve;
            });
          }
        },
        cancel() {
          stream.cancelled = true;
          stream.deadlines?.dispose();
          self._settleResolve(stream.completed, false);
          self._settleResolve(stream.trailers, null);
          self._discardUnread(stream);
          if (!stream.closed) self._sendRst(stream, H2_ERROR.CANCEL);
          self._removeStream(stream);
          return undefined;
        },
      },
      { highWaterMark: 0 },
    );
    return Object.assign(rs, {
      completed: stream.completed.promise,
      trailers: stream.trailers.promise,
    });
  }

  /** @private */
  _wakePull(stream) {
    if (stream.pullWaiter) {
      const w = stream.pullWaiter;
      stream.pullWaiter = null;
      w();
    }
  }

  /** @private */
  _consumeStream(stream, n) {
    this._replenish(stream, n);
    this._replenishConn(n);
  }

  /** @private */
  _replenish(stream, n) {
    if (n <= 0 || stream.closed || stream.recvEnded || this._fatal || this._closed) return;
    stream.recvConsumed += n;
    const threshold = Math.max(1, this._ourInitialWindow >>> 1);
    if (stream.recvConsumed >= threshold) {
      const inc = stream.recvConsumed;
      stream.recvConsumed = 0;
      stream.recvWindow += inc;
      this._write(windowUpdateFrame(stream.id, inc)).catch(() => {});
    }
  }

  /** @private */
  _replenishConn(n) {
    if (n <= 0 || this._fatal || this._closed) return;
    this._connConsumed += n;
    const threshold = Math.max(1, this._ourConnWindow >>> 1);
    if (this._connConsumed >= threshold) {
      const inc = this._connConsumed;
      this._connConsumed = 0;
      this._connRecvWindow += inc;
      this._write(windowUpdateFrame(0, inc)).catch(() => {});
    }
  }

  // ------------------------------------------------------------------ read loop

  /** @private */
  async _readLoop() {
    for (;;) {
      const frame = await readFrame(this._reader, this._ourMaxFrameSize);
      if (frame === null) {
        this._die(
          this._streams.size === 0
            ? null
            : new Http2Error(codes.HTTP2_PROTOCOL, 'connection closed with streams still open'),
        );
        return;
      }
      if (this._fatal) return;
      this._dispatchFrame(frame);
    }
  }

  /** @private */
  _isIdleOrInvalidClientStream(streamId) {
    return streamId === 0 || (streamId & 1) === 0 || streamId >= this._nextStreamId;
  }

  /** @private */
  _dispatchFrame(frame) {
    const { type, flags, streamId, payload } = frame;

    if (this._continuation) {
      if (type !== FRAME.CONTINUATION || streamId !== this._continuation.streamId) {
        this._die(
          new Http2Error(
            codes.HTTP2_PROTOCOL,
            `expected CONTINUATION on stream ${this._continuation.streamId}, got frame type ` +
              `${type} on stream ${streamId}`,
            { expectedStream: this._continuation.streamId, gotType: type, gotStream: streamId },
          ),
        );
        return;
      }
      this._onContinuation(flags, payload);
      return;
    }

    if (this._expectFirstSettings) {
      if (type !== FRAME.SETTINGS || (flags & FLAG.ACK) !== 0) {
        this._die(
          new Http2Error(
            codes.HTTP2_PROTOCOL,
            type !== FRAME.SETTINGS
              ? `first frame from the server was type ${type}, expected SETTINGS`
              : 'first frame from the server was SETTINGS ACK, expected SETTINGS',
            { type, flags },
          ),
        );
        return;
      }
      this._expectFirstSettings = false;
    }

    switch (type) {
      case FRAME.SETTINGS:
        this._onSettings(flags, streamId, payload);
        break;
      case FRAME.HEADERS:
        this._onHeaders(flags, streamId, payload);
        break;
      case FRAME.DATA:
        this._onData(flags, streamId, payload);
        break;
      case FRAME.WINDOW_UPDATE:
        this._onWindowUpdate(streamId, payload);
        break;
      case FRAME.RST_STREAM:
        this._onRstStream(streamId, payload);
        break;
      case FRAME.PING:
        this._onPing(flags, streamId, payload);
        break;
      case FRAME.GOAWAY:
        this._onGoaway(streamId, payload);
        break;
      case FRAME.PUSH_PROMISE:
        this._die(
          new Http2Error(
            codes.HTTP2_PUSH_UNEXPECTED,
            'server sent PUSH_PROMISE despite SETTINGS_ENABLE_PUSH = 0',
          ),
        );
        break;
      case FRAME.PRIORITY:
        if (streamId === 0) {
          this._die(new Http2Error(codes.HTTP2_PROTOCOL, 'PRIORITY frame on stream 0'));
        } else if (payload.length !== 5) {
          this._die(
            new Http2Error(
              codes.HTTP2_FRAME_SIZE,
              `PRIORITY payload is ${payload.length} bytes, must be 5`,
            ),
          );
        }
        break;
      case FRAME.CONTINUATION:
        this._die(
          new Http2Error(codes.HTTP2_PROTOCOL, 'CONTINUATION frame with no open header block'),
        );
        break;
      default:
        break;
    }
  }

  /** @private */
  _onSettings(flags, streamId, payload) {
    if (streamId !== 0) {
      this._die(new Http2Error(codes.HTTP2_PROTOCOL, 'SETTINGS on a non-zero stream'));
      return;
    }
    if (flags & FLAG.ACK) {
      if (payload.length !== 0) {
        this._die(new Http2Error(codes.HTTP2_FRAME_SIZE, 'SETTINGS ACK must have an empty payload'));
      }
      return;
    }
    let entries;
    try {
      entries = parseSettings(payload);
    } catch (err) {
      this._die(err);
      return;
    }
    for (const [id, value] of entries) {
      switch (id) {
        case SETTINGS.INITIAL_WINDOW_SIZE: {
          if (value > MAX_WINDOW) {
            this._die(
              new Http2Error(
                codes.HTTP2_FLOW_CONTROL,
                `SETTINGS_INITIAL_WINDOW_SIZE ${value} exceeds ${MAX_WINDOW}`,
                { value },
              ),
              H2_ERROR.FLOW_CONTROL_ERROR,
            );
            return;
          }
          const delta = value - this._peerInitialWindow;
          this._peerInitialWindow = value;
          for (const stream of this._streams.values()) {
            stream.sendWindow += delta;
            if (stream.sendWindow > MAX_WINDOW) {
              this._die(
                new Http2Error(
                  codes.HTTP2_FLOW_CONTROL,
                  `stream ${stream.id} send window overflowed ${MAX_WINDOW}`,
                  { streamId: stream.id, window: stream.sendWindow },
                ),
                H2_ERROR.FLOW_CONTROL_ERROR,
              );
              return;
            }
            if (stream.sendWindow > 0) this._wakeSendWaiters(stream);
          }
          break;
        }
        case SETTINGS.MAX_FRAME_SIZE:
          if (value < DEFAULT_MAX_FRAME_SIZE || value > MAX_ALLOWED_FRAME_SIZE) {
            this._die(
              new Http2Error(codes.HTTP2_PROTOCOL, `illegal SETTINGS_MAX_FRAME_SIZE ${value}`, {
                value,
              }),
            );
            return;
          }
          this._peerMaxFrameSize = value;
          break;
        case SETTINGS.MAX_CONCURRENT_STREAMS:
          this._peerMaxConcurrent = value;
          break;
        case SETTINGS.HEADER_TABLE_SIZE:
          this._peerHeaderTableSize = value;
          if (value < this._ackedPeerTableSize || this._minPeerTableSize !== null) {
            this._minPeerTableSize =
              this._minPeerTableSize === null ? value : Math.min(this._minPeerTableSize, value);
          }
          break;
        case SETTINGS.ENABLE_PUSH:
          if (value !== 0 && value !== 1) {
            this._die(new Http2Error(codes.HTTP2_PROTOCOL, `illegal SETTINGS_ENABLE_PUSH ${value}`));
            return;
          }
          break;
        default:
          break;
      }
    }
    this._writeControl(settingsFrame([], true));
  }

  /** @private */
  _onHeaders(flags, streamId, payload) {
    if (this._isIdleOrInvalidClientStream(streamId)) {
      this._die(new Http2Error(codes.HTTP2_PROTOCOL, `HEADERS on invalid or idle stream ${streamId}`));
      return;
    }
    let fragment;
    try {
      fragment = headersBlockFragment(payload, flags);
    } catch (err) {
      this._die(err);
      return;
    }
    const endStream = (flags & FLAG.END_STREAM) !== 0;
    if (flags & FLAG.END_HEADERS) {
      this._completeHeaderBlock(streamId, fragment, endStream);
    } else {
      this._continuation = {
        streamId,
        fragments: [fragment.slice()],
        bytes: fragment.length + HEADER_FRAGMENT_OVERHEAD,
        frames: 1,
        endStream,
      };
      if (!this._headerBlockWithinCap()) return;
    }
  }

  /** @private */
  _endRecv(stream) {
    const exempt = stream.method === 'HEAD' || stream.status === 204 || stream.status === 304;
    if (!exempt && stream.declaredLength !== null && stream.receivedLength !== stream.declaredLength) {
      this._resetStream(
        stream,
        H2_ERROR.PROTOCOL_ERROR,
        new Http2Error(
          codes.HTTP2_PROTOCOL,
          `response body ended at ${stream.receivedLength} bytes against a declared ` +
            `content-length of ${stream.declaredLength}`,
          { declared: stream.declaredLength, received: stream.receivedLength },
        ),
      );
      return false;
    }
    stream.recvEnded = true;
    return true;
  }

  /** @private */
  _headerBlockWithinCap() {
    const { bytes, frames, streamId } = this._continuation;
    if (bytes <= this._maxHeaderBlockBytes) return true;
    this._continuation = null;
    this._die(
      new Http2Error(
        codes.HTTP2_PROTOCOL,
        `header block on stream ${streamId} reached ${bytes} charged bytes across ${frames} ` +
          `HEADERS and CONTINUATION frames, over the ${this._maxHeaderBlockBytes} byte cap`,
        { streamId, bytes, frames, cap: this._maxHeaderBlockBytes },
      ),
    );
    return false;
  }

  /** @private */
  _onContinuation(flags, payload) {
    this._continuation.fragments.push(payload.slice());
    this._continuation.bytes += payload.length + HEADER_FRAGMENT_OVERHEAD;
    this._continuation.frames += 1;
    if (!this._headerBlockWithinCap()) return;
    if (flags & FLAG.END_HEADERS) {
      const { streamId, fragments, endStream } = this._continuation;
      this._continuation = null;
      this._completeHeaderBlock(streamId, concat(fragments), endStream);
    }
  }

  /** @private */
  _completeHeaderBlock(streamId, block, endStream) {
    let pairs;
    try {
      pairs = this._decoder.decode(block);
    } catch (err) {
      this._die(err);
      return;
    }
    const stream = this._streams.get(streamId);
    if (!stream) return;
    if (!stream.responseReceived) {
      this._deliverResponseHead(stream, pairs, endStream);
    } else {
      this._deliverTrailers(stream, pairs, endStream);
    }
  }

  /** @private */
  _deliverResponseHead(stream, pairs, endStream) {
    let head;
    try {
      head = parseResponseHeaders(pairs);
    } catch (err) {
      this._resetStream(stream, H2_ERROR.PROTOCOL_ERROR, err);
      return;
    }
    if (head.status >= 100 && head.status <= 199) {
      if (endStream) {
        this._resetStream(
          stream,
          H2_ERROR.PROTOCOL_ERROR,
          new Http2Error(codes.HTTP2_HEADER, `interim ${head.status} response ended the stream`),
        );
        return;
      }
      if (++stream.interimCount > MAX_INTERIM_RESPONSES) {
        this._resetStream(
          stream,
          H2_ERROR.PROTOCOL_ERROR,
          new Http2Error(
            codes.HTTP2_HEADER,
            `received more than ${MAX_INTERIM_RESPONSES} 1xx informational responses`,
            { limit: MAX_INTERIM_RESPONSES },
          ),
        );
      }
      return;
    }
    stream.responseReceived = true;
    stream.status = head.status;

    const cl = parseContentLength(head.headers.get('content-length'));
    if (!cl.ok) {
      this._resetStream(
        stream,
        H2_ERROR.PROTOCOL_ERROR,
        new Http2Error(
          codes.HTTP2_PROTOCOL,
          `response carries a malformed content-length (${JSON.stringify(cl.raw)})`,
          { contentLength: cl.raw },
        ),
      );
      return;
    }
    stream.declaredLength = cl.length;
    stream.receivedLength = 0;

    const bodiless = stream.method === 'HEAD' || stream.status === 204 || stream.status === 304;
    if (!bodiless && stream.declaredLength !== null && stream.declaredLength > stream.maxBodyBytes) {
      this._resetStream(
        stream,
        H2_ERROR.CANCEL,
        new LimitError(
          codes.LIMIT_BODY,
          `declared content-length ${stream.declaredLength} exceeds the ${stream.maxBodyBytes} byte limit`,
          { length: stream.declaredLength, limit: stream.maxBodyBytes },
        ),
      );
      return;
    }

    if (endStream) {
      if (!this._endRecv(stream)) return;
      this._settleResolve(stream.completed, true);
      this._settleResolve(stream.trailers, null);
      this._wakePull(stream);
    }
    this._settleResolve(stream.head, {
      status: head.status,
      statusText: '',
      headers: head.headers,
      setCookie: head.setCookie,
      httpVersion: '2',
      body: stream.body,
    });
    if (endStream) this._maybeCloseStream(stream);
  }

  /** @private */
  _deliverTrailers(stream, pairs, endStream) {
    if (stream.recvEnded) {
      this._resetStream(
        stream,
        H2_ERROR.STREAM_CLOSED,
        new Http2Error(codes.HTTP2_STREAM_CLOSED, 'trailing HEADERS received after END_STREAM'),
      );
      return;
    }
    if (!endStream) {
      this._resetStream(
        stream,
        H2_ERROR.PROTOCOL_ERROR,
        new Http2Error(codes.HTTP2_TRAILER, 'trailing HEADERS without END_STREAM'),
      );
      return;
    }
    try {
      stream.trailerFields = parseTrailers(pairs);
    } catch (err) {
      this._resetStream(stream, H2_ERROR.PROTOCOL_ERROR, err);
      return;
    }
    if (!this._endRecv(stream)) return;
    this._wakePull(stream);
    this._maybeCloseStream(stream);
  }

  /** @private */
  _onData(flags, streamId, payload) {
    if (streamId === 0) {
      this._die(new Http2Error(codes.HTTP2_PROTOCOL, 'DATA frame on stream 0'));
      return;
    }
    if ((streamId & 1) === 0 || streamId >= this._nextStreamId) {
      this._die(new Http2Error(codes.HTTP2_PROTOCOL, `DATA frame on idle or invalid stream ${streamId}`));
      return;
    }
    const flowLen = payload.byteLength;
    this._connRecvWindow -= flowLen;
    if (this._connRecvWindow < 0) {
      this._die(
        new Http2Error(codes.HTTP2_FLOW_CONTROL, 'peer overran the connection flow-control window'),
        H2_ERROR.FLOW_CONTROL_ERROR,
      );
      return;
    }
    const stream = this._streams.get(streamId);
    if (!stream || stream.closed) {
      this._replenishConn(flowLen);
      return;
    }
    if (stream.recvEnded) {
      this._replenishConn(flowLen);
      this._resetStream(
        stream,
        H2_ERROR.STREAM_CLOSED,
        new Http2Error(codes.HTTP2_STREAM_CLOSED, 'DATA frame received after END_STREAM'),
      );
      return;
    }
    if (!stream.responseReceived) {
      this._replenishConn(flowLen);
      this._resetStream(
        stream,
        H2_ERROR.PROTOCOL_ERROR,
        new Http2Error(codes.HTTP2_STREAM_STATE, 'DATA before response HEADERS'),
      );
      return;
    }
    let data;
    try {
      data = flags & FLAG.PADDED ? stripPadding(payload).data : payload;
    } catch (err) {
      this._die(err);
      return;
    }
    stream.recvWindow -= flowLen;
    if (stream.recvWindow < 0) {
      this._replenishConn(flowLen);
      this._resetStream(
        stream,
        H2_ERROR.FLOW_CONTROL_ERROR,
        new Http2Error(codes.HTTP2_FLOW_CONTROL, 'peer overran the stream window'),
      );
      return;
    }

    const overhead = flowLen - data.byteLength;
    if (overhead > 0) {
      this._replenishConn(overhead);
      this._replenish(stream, overhead);
    }

    const bodiless = stream.method === 'HEAD' || stream.status === 204 || stream.status === 304;
    if (bodiless && data.byteLength > 0) {
      this._replenishConn(data.byteLength);
      this._resetStream(
        stream,
        H2_ERROR.PROTOCOL_ERROR,
        new Http2Error(
          codes.HTTP2_PROTOCOL,
          `unexpected DATA payload on bodiless ${stream.method} ${stream.status} response`,
        ),
      );
      return;
    }

    stream.receivedLength += data.byteLength;
    if (stream.declaredLength !== null && stream.receivedLength > stream.declaredLength) {
      this._replenishConn(data.byteLength);
      this._resetStream(
        stream,
        H2_ERROR.PROTOCOL_ERROR,
        new Http2Error(
          codes.HTTP2_PROTOCOL,
          `response body is longer than its content-length: ${stream.receivedLength} bytes so ` +
            `far against a declared ${stream.declaredLength}`,
          { declared: stream.declaredLength, received: stream.receivedLength },
        ),
      );
      return;
    }
    if (stream.receivedLength > stream.maxBodyBytes) {
      this._replenishConn(data.byteLength);
      this._resetStream(
        stream,
        H2_ERROR.CANCEL,
        new LimitError(
          codes.LIMIT_BODY,
          `HTTP/2 response body reached ${stream.receivedLength} bytes, over the ${stream.maxBodyBytes} byte limit`,
          { received: stream.receivedLength, limit: stream.maxBodyBytes },
        ),
      );
      return;
    }

    if (data.byteLength > 0) {
      // Avoid copying full frames; copy only tiny subarrays that would pin a much larger buffer.
      const chunk =
        data.buffer.byteLength > data.byteLength * 2 && data.buffer.byteLength > 1024
          ? data.slice()
          : data;
      stream.recvQueue.push(chunk);
      stream.recvQueuedBytes += chunk.byteLength;
      this._wakePull(stream);
    }
    if (flags & FLAG.END_STREAM) {
      if (!this._endRecv(stream)) return;
      this._wakePull(stream);
      this._maybeCloseStream(stream);
    }
  }

  /** @private */
  _onWindowUpdate(streamId, payload) {
    let inc;
    try {
      inc = parseWindowUpdate(payload);
    } catch (err) {
      this._die(err);
      return;
    }
    if (streamId !== 0 && ((streamId & 1) === 0 || streamId >= this._nextStreamId)) {
      this._die(
        new Http2Error(codes.HTTP2_PROTOCOL, `WINDOW_UPDATE on idle or invalid stream ${streamId}`),
      );
      return;
    }
    if (inc === 0) {
      if (streamId === 0) {
        this._die(
          new Http2Error(codes.HTTP2_PROTOCOL, 'connection WINDOW_UPDATE with a zero increment'),
        );
      } else {
        const stream = this._streams.get(streamId);
        if (stream) {
          this._resetStream(
            stream,
            H2_ERROR.PROTOCOL_ERROR,
            new Http2Error(codes.HTTP2_PROTOCOL, 'zero WINDOW_UPDATE increment'),
          );
        }
      }
      return;
    }
    if (streamId === 0) {
      this._connSendWindow += inc;
      if (this._connSendWindow > MAX_WINDOW) {
        this._die(
          new Http2Error(codes.HTTP2_FLOW_CONTROL, 'connection send window exceeded 2^31-1'),
          H2_ERROR.FLOW_CONTROL_ERROR,
        );
        return;
      }
      this._wakeSendWaiters(null);
    } else {
      const stream = this._streams.get(streamId);
      if (!stream) return;
      stream.sendWindow += inc;
      if (stream.sendWindow > MAX_WINDOW) {
        this._resetStream(
          stream,
          H2_ERROR.FLOW_CONTROL_ERROR,
          new Http2Error(codes.HTTP2_FLOW_CONTROL, 'stream send window exceeded 2^31-1'),
        );
        return;
      }
      this._wakeSendWaiters(stream);
    }
  }

  /** @private */
  _onRstStream(streamId, payload) {
    let errorCode;
    try {
      errorCode = parseRstStream(payload);
    } catch (err) {
      this._die(err);
      return;
    }
    if (this._isIdleOrInvalidClientStream(streamId)) {
      this._die(
        new Http2Error(codes.HTTP2_PROTOCOL, `RST_STREAM on idle or invalid stream ${streamId}`),
      );
      return;
    }
    const stream = this._streams.get(streamId);
    if (!stream) return;
    const name = H2_ERROR_NAME[errorCode] ?? `0x${errorCode.toString(16)}`;
    const retryable = errorCode === H2_ERROR.REFUSED_STREAM && !stream.responseReceived;
    const err = retryable
      ? new Http2Retryable(codes.HTTP2_STREAM_CLOSED, 'server refused the stream (REFUSED_STREAM)', {
          errorCode,
        })
      : new Http2Error(codes.HTTP2_STREAM_CLOSED, `server reset the stream: ${name}`, {
          errorCode,
        });
    this._failStream(stream, err);
  }

  /** @private */
  _onPing(flags, streamId, payload) {
    if (streamId !== 0) {
      this._die(new Http2Error(codes.HTTP2_PROTOCOL, 'PING on a non-zero stream'));
      return;
    }
    if (payload.length !== 8) {
      this._die(
        new Http2Error(codes.HTTP2_FRAME_SIZE, `PING payload is ${payload.length} bytes, must be 8`),
      );
      return;
    }
    if (flags & FLAG.ACK) return;
    this._writeControl(pingFrame(payload.slice(), true));
  }

  /** @private */
  _onGoaway(streamId, payload) {
    if (streamId !== 0) {
      this._die(new Http2Error(codes.HTTP2_PROTOCOL, 'GOAWAY on a non-zero stream'));
      return;
    }
    let g;
    try {
      g = parseGoaway(payload);
    } catch (err) {
      this._die(err);
      return;
    }
    if (this._goaway && g.lastStreamId > this._goaway.lastStreamId) {
      this._die(
        new Http2Error(
          codes.HTTP2_PROTOCOL,
          `GOAWAY lastStreamId increased from ${this._goaway.lastStreamId} to ${g.lastStreamId}`,
        ),
      );
      return;
    }
    this._goaway = { lastStreamId: g.lastStreamId, errorCode: g.errorCode };
    for (const stream of [...this._streams.values()]) {
      if (stream.id > g.lastStreamId && !stream.responseReceived) {
        const name = H2_ERROR_NAME[g.errorCode] ?? `0x${g.errorCode.toString(16)}`;
        this._failStream(
          stream,
          new Http2Retryable(codes.HTTP2_GOAWAY, `stream not processed before GOAWAY (${name})`, {
            errorCode: g.errorCode,
          }),
        );
      }
    }
    if (this._onDrain) {
      const cb = this._onDrain;
      this._onDrain = null;
      cb(this._goaway);
    }
  }

  // ------------------------------------------------------------------ stream teardown

  /** @private */
  _discardUnread(stream) {
    if (stream.recvQueuedBytes > 0) {
      const unread = stream.recvQueuedBytes;
      stream.recvQueuedBytes = 0;
      stream.recvQueue.length = 0;
      stream.recvHead = 0;
      this._replenishConn(unread);
    }
  }

  /** @private */
  _removeStream(stream) {
    if (stream.closed) return;
    stream.closed = true;
    this._streams.delete(stream.id);
    if (stream._abortSignal && stream._onAbort) {
      stream._abortSignal.removeEventListener('abort', stream._onAbort);
      stream._abortSignal = null;
      stream._onAbort = null;
    }
    this._wakePull(stream);
    this._wakeSendWaiters(stream);
  }

  /** @private */
  _rejectStream(stream, err) {
    if (!stream.bodyError) stream.bodyError = err;
    this._settleReject(stream.head, err);
    this._settleReject(stream.completed, err);
    this._settleReject(stream.trailers, err);
    this._wakePull(stream);
  }

  /** @private */
  _sendRst(stream, errorCode) {
    if (stream.rstSent) return;
    stream.rstSent = true;
    if (!this._fatal && !this._closed) {
      this._write(rstStreamFrame(stream.id, errorCode)).catch(() => {});
    }
  }

  /** @private */
  _maybeCloseStream(stream) {
    if (stream.recvEnded && stream.localEnded) this._removeStream(stream);
  }

  /** @private */
  _failStream(stream, err) {
    this._discardUnread(stream);
    this._removeStream(stream);
    this._rejectStream(stream, err);
  }

  /** @private */
  _resetStream(stream, errorCode, err) {
    this._discardUnread(stream);
    this._sendRst(stream, errorCode);
    this._removeStream(stream);
    if (err) this._rejectStream(stream, err);
  }

  // ------------------------------------------------------------------ connection teardown

  /** @private */
  _die(err, h2ErrorCode) {
    void this._teardown({
      err: err ?? null,
      h2ErrorCode: h2ErrorCode ?? goawayCodeFor(err),
      awaitTransport: false,
    });
  }

  /** Graceful shutdown: best-effort GOAWAY(NO_ERROR), fail active streams, close transport. */
  async close() {
    await this._teardown({
      err: null,
      h2ErrorCode: H2_ERROR.NO_ERROR,
      awaitTransport: true,
      clientClose: true,
    });
  }

  /** @private */
  async _teardown({ err, h2ErrorCode, awaitTransport, clientClose = false }) {
    if (this._closed && this._fatal) {
      if (awaitTransport) await quietClose(this._transport);
      return;
    }
    const wasClosed = this._closed;
    this._closed = true;
    const fatal =
      this._fatal ??
      err ??
      new Http2Error(
        codes.HTTP2_PROTOCOL,
        clientClose ? 'connection closed by client' : 'connection closed',
      );
    this._fatal = fatal;

    if (!wasClosed) {
      this._write(goawayFrame(this._lastPeerStreamId, h2ErrorCode), false).catch(() => {});
    }
    for (const stream of [...this._streams.values()]) {
      this._failStream(stream, fatal);
    }
    this._wakeSendWaiters(null);

    void this._writer?.close?.().catch?.(() => {});
    try {
      void this._reader.cancel?.(fatal);
    } catch {
      /* already gone */
    }

    if (awaitTransport) {
      await quietClose(this._transport);
    } else {
      void quietClose(this._transport);
    }

    if (this._onClose) {
      const cb = this._onClose;
      this._onClose = null;
      cb(clientClose ? null : err ?? null);
    }
  }

  /** @private */
  _settleResolve(d, value) {
    if (d.settled) return;
    d.settled = true;
    d.resolve(value);
  }

  /** @private */
  _settleReject(d, err) {
    if (d.settled) return;
    d.settled = true;
    d.reject(err);
  }
}

// ---------------------------------------------------------------------- header building / parsing

/**
 * Build the ordered HPACK field list for a request, emitting all four mandatory pseudo-headers
 * in `opts.pseudoHeaderOrder` (appending any omitted ones) followed by regular headers.
 * @param {{ method: string, scheme: string, authority: string, path: string,
 *   headers: Array<[string, string]> }} req
 * @param {{ pseudoHeaderOrder?: string[] | null,
 *   hpackIndexing?: Record<string, 'incremental'|'without'|'never'> | null }} [opts]
 * @returns {import('./hpack.js').HpackField[]}
 */
export function buildRequestFields({ method, scheme, authority, path, headers }, opts = {}) {
  const pseudo = { ':method': method, ':scheme': scheme, ':authority': authority, ':path': path };
  const order = opts.pseudoHeaderOrder ?? PSEUDO_HEADER_ORDER;
  const indexingFor = (name) =>
    opts.hpackIndexing?.[name] ?? (name === ':path' ? 'without' : 'incremental');

  const fields = [];
  const seen = new Set();
  for (const name of order) {
    if (!(name in pseudo) || seen.has(name)) continue;
    seen.add(name);
    fields.push({ name, value: pseudo[name], indexing: indexingFor(name) });
  }
  for (const name of PSEUDO_HEADER_ORDER) {
    if (seen.has(name)) continue;
    fields.push({ name, value: pseudo[name], indexing: indexingFor(name) });
  }
  for (const [name, value] of headers) {
    fields.push({ name, value, indexing: indexingFor(name) });
  }
  return fields;
}

/** @private */
function parseResponseHeaders(pairs) {
  let status = null;
  let sawRegular = false;
  const headers = new Headers();
  const setCookie = [];
  for (const [name, value] of pairs) {
    if (name.length === 0) {
      throw new Http2Error(codes.HTTP2_HEADER, 'empty header field name');
    }
    if (name[0] === ':') {
      if (sawRegular) {
        throw new Http2Error(
          codes.HTTP2_HEADER,
          `pseudo-header ${name} appeared after a regular header`,
        );
      }
      if (name !== ':status') {
        throw new Http2Error(codes.HTTP2_HEADER, `unknown response pseudo-header ${name}`, { name });
      }
      if (status !== null) {
        throw new Http2Error(codes.HTTP2_HEADER, 'duplicate :status pseudo-header');
      }
      if (!/^[0-9]{3}$/.test(value)) {
        throw new Http2Error(
          codes.HTTP2_HEADER,
          `:status ${JSON.stringify(value)} is not three digits`,
          { value },
        );
      }
      status = Number(value);
      if (status < 100) {
        throw new Http2Error(codes.HTTP2_HEADER, `:status ${value} is below 100`, { value });
      }
      if (status === 101) {
        throw new Http2Error(
          codes.HTTP2_HEADER,
          '101 Switching Protocols is forbidden in HTTP/2 (RFC 9113 s8.6)',
        );
      }
      continue;
    }
    assertHeaderNameGrammar(name, codes.HTTP2_HEADER);
    assertHeaderValueGrammar(name, value, codes.HTTP2_HEADER);
    if (FORBIDDEN_H2_HEADERS.has(name)) {
      throw new Http2Error(
        codes.HTTP2_HEADER,
        `connection-specific header ${name} is forbidden in HTTP/2`,
        { name },
      );
    }
    if (name === 'te' && value.toLowerCase() !== 'trailers') {
      throw new Http2Error(codes.HTTP2_HEADER, 'the only legal te value in HTTP/2 is "trailers"');
    }
    sawRegular = true;
    if (name === 'set-cookie') setCookie.push(value);
    headers.append(name, value);
  }
  if (status === null) {
    throw new Http2Error(codes.HTTP2_HEADER, 'response has no :status pseudo-header');
  }
  return { status, headers, setCookie };
}

/** @private */
function parseTrailers(pairs) {
  const trailers = new Headers();
  for (const [name, value] of pairs) {
    if (name.length === 0 || name[0] === ':') {
      throw new Http2Error(
        codes.HTTP2_TRAILER,
        `trailer field ${JSON.stringify(name)} is not a regular header`,
      );
    }
    assertHeaderNameGrammar(name, codes.HTTP2_TRAILER);
    assertHeaderValueGrammar(name, value, codes.HTTP2_TRAILER);
    if (FORBIDDEN_H2_HEADERS.has(name)) {
      throw new Http2Error(
        codes.HTTP2_TRAILER,
        `connection-specific header ${name} is forbidden in a trailer`,
      );
    }
    if (name === 'te' && value.toLowerCase() !== 'trailers') {
      throw new Http2Error(codes.HTTP2_TRAILER, 'the only legal te value in HTTP/2 is "trailers"');
    }
    trailers.append(name, value);
  }
  return trailers;
}

/** @private */
function assertHeaderNameGrammar(name, code) {
  if (/[A-Z]/.test(name)) {
    throw new Http2Error(code, `header name ${JSON.stringify(name)} contains an uppercase letter`, {
      name,
    });
  }
  if (!H2_TOKEN_RE.test(name)) {
    throw new Http2Error(code, `header name ${JSON.stringify(name)} contains an illegal byte`, {
      name,
    });
  }
}

/** @private */
function assertHeaderValueGrammar(name, value, code) {
  if (!FIELD_VALUE_RE.test(value)) {
    throw new Http2Error(code, `header ${name} value contains a forbidden control byte`, {
      name,
      value,
    });
  }
}
