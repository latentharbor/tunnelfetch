/**
 * Build the ordered HPACK field list for a request, emitting all four mandatory pseudo-headers
 * in `opts.pseudoHeaderOrder` (appending any omitted ones) followed by regular headers.
 * @param {{ method: string, scheme: string, authority: string, path: string,
 *   headers: Array<[string, string]> }} req
 * @param {{ pseudoHeaderOrder?: string[] | null,
 *   hpackIndexing?: Record<string, 'incremental'|'without'|'never'> | null }} [opts]
 * @returns {import('./hpack.js').HpackField[]}
 */
export function buildRequestFields({ method, scheme, authority, path, headers }: {
    method: string;
    scheme: string;
    authority: string;
    path: string;
    headers: Array<[string, string]>;
}, opts?: {
    pseudoHeaderOrder?: string[] | null;
    hpackIndexing?: Record<string, "incremental" | "without" | "never"> | null;
}): import("./hpack.js").HpackField[];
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
export class Http2Retryable extends Http2Error {
}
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
    constructor(duplex: {
        readable?: ReadableStream<Uint8Array>;
        writable?: WritableStream<Uint8Array>;
        record?: import("../tls/record.js").RecordLayer;
        close?: () => unknown;
    }, opts?: Http2ConnectionOptions);
    /** @private */
    private _record;
    /** @private */
    private _reader;
    /** @private */
    private _writer;
    /** @private */
    private _transport;
    info: import("../transport.js").ConnectionInfo | null;
    /** @private */
    private _ourInitialWindow;
    /** @private */
    private _ourConnWindow;
    /** @private */
    private _ourMaxConcurrent;
    /** @private */
    private _ourHeaderTableSize;
    /** @private */
    private _ourMaxFrameSize;
    /** @private */
    private _peerInitialWindow;
    /** @private */
    private _peerMaxFrameSize;
    /** @private */
    private _peerMaxConcurrent;
    /** @private */
    private _peerHeaderTableSize;
    /** @private */
    private _ackedPeerTableSize;
    /** @private @type {number | null} */
    private _minPeerTableSize;
    /** @private */
    private _connRecvWindow;
    /** @private */
    private _connConsumed;
    /** @private */
    private _connSendWindow;
    /** @private @type {Array<() => void>} */
    private _connSendWaiters;
    /** @private */
    private _decoder;
    /** @private @type {Map<number, object>} */
    private _streams;
    /** @private */
    private _nextStreamId;
    /** @private */
    private _lastPeerStreamId;
    /** @private */
    private _continuation;
    /** @private */
    private _maxHeaderBlockBytes;
    /** @private */
    private _settingsFlight;
    /** @private */
    private _pseudoHeaderOrder;
    /** @private */
    private _hpackIndexing;
    /** @private */
    private _headersPriority;
    /** @private */
    private _expectFirstSettings;
    /** @private @type {Error | null} */
    private _fatal;
    /** @private @type {{ lastStreamId: number, errorCode: number } | null} */
    private _goaway;
    /** @private */
    private _closed;
    /** @private */
    private _onDrain;
    /** @private */
    private _onClose;
    /** @private */
    private _writeChain;
    /** @private */
    private _pendingControlFrames;
    /** Whether a new request may be dispatched onto this connection right now. */
    canDispatch(): boolean;
    get activeStreams(): number;
    /** @private */
    private _sendPreface;
    /** @private */
    private _write;
    /** @private */
    private _writeControl;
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
    request({ method, scheme, authority, path, headers, body, signal, maxBodyBytes, deadlines }: {
        method: string;
        scheme: string;
        authority: string;
        path: string;
        headers: Array<[string, string]>;
        body?: Uint8Array<ArrayBufferLike> | null | undefined;
        signal?: AbortSignal | undefined;
        maxBodyBytes?: number | undefined;
        deadlines?: import("../util/deadline.js").DeadlineController | null | undefined;
    }, opts?: {
        maxBodyBytes?: number;
    }): Promise<Http2ResponseHead>;
    /** @private */
    private _createStream;
    /** @private */
    private _sendHeaderBlock;
    /** @private */
    private _sendBody;
    /** @private */
    private _awaitSendWindow;
    /** @private */
    private _wakeSendWaiters;
    /** @private */
    private _makeBodyStream;
    /** @private */
    private _wakePull;
    /** @private */
    private _consumeStream;
    /** @private */
    private _replenish;
    /** @private */
    private _replenishConn;
    /** @private */
    private _readLoop;
    /** @private */
    private _isIdleOrInvalidClientStream;
    /** @private */
    private _dispatchFrame;
    /** @private */
    private _onSettings;
    /** @private */
    private _onHeaders;
    /** @private */
    private _endRecv;
    /** @private */
    private _headerBlockWithinCap;
    /** @private */
    private _onContinuation;
    /** @private */
    private _completeHeaderBlock;
    /** @private */
    private _deliverResponseHead;
    /** @private */
    private _deliverTrailers;
    /** @private */
    private _onData;
    /** @private */
    private _onWindowUpdate;
    /** @private */
    private _onRstStream;
    /** @private */
    private _onPing;
    /** @private */
    private _onGoaway;
    /** @private */
    private _discardUnread;
    /** @private */
    private _removeStream;
    /** @private */
    private _rejectStream;
    /** @private */
    private _sendRst;
    /** @private */
    private _maybeCloseStream;
    /** @private */
    private _failStream;
    /** @private */
    private _resetStream;
    /** @private */
    private _die;
    /** Graceful shutdown: best-effort GOAWAY(NO_ERROR), fail active streams, close transport. */
    close(): Promise<void>;
    /** @private */
    private _teardown;
    /** @private */
    private _settleResolve;
    /** @private */
    private _settleReject;
}
export type BodyStream = ReadableStream<Uint8Array> & {
    completed: Promise<boolean>;
    trailers: Promise<Headers | null>;
};
export type Http2ResponseHead = {
    status: number;
    statusText: string;
    headers: Headers;
    setCookie: string[];
    httpVersion: "2";
    body: BodyStream;
};
export type Http2ConnectionOptions = {
    info?: import("../transport.js").ConnectionInfo | undefined;
    initialWindowSize?: number | undefined;
    connectionWindow?: number | undefined;
    maxConcurrentStreams?: number | undefined;
    maxHeaderTableSize?: number | undefined;
    maxFrameSize?: number | undefined;
    maxHeaderListSize?: number | undefined;
    pseudoHeaderOrder?: string[] | undefined;
    hpackIndexing?: Record<string, "without" | "incremental" | "never"> | undefined;
    settings?: [number, number][] | undefined;
    headersPriority?: {
        exclusive?: boolean;
        streamDependency?: number;
        weight: number;
    } | null | undefined;
    maxHeaderBlockBytes?: number | undefined;
    onDrain?: ((goaway: {
        lastStreamId: number;
        errorCode: number;
    }) => void) | undefined;
    onClose?: ((err: Error | null) => void) | undefined;
};
import { Http2Error } from '../errors.js';
