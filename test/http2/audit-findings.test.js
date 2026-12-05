// HTTP/2 against a MALICIOUS SERVER: it controls every frame, and nothing it sends has been
// authenticated by anything above the TLS layer.
//
// These four came out of an adversarial review of v1.1.0 and were all real. They were originally
// written the other way round — asserting the flaw was PRESENT — which passes today and turns red
// the moment someone fixes it, backwards for a regression suite. They now assert the correct
// behaviour, so each failed before its fix and passes after.

import test from 'node:test';
import assert from 'node:assert/strict';
import { Http2Connection, Http2Retryable } from '../../src/http2/connection.js';
import { LimitError, codes } from '../../src/errors.js';
import { ByteReader } from '../../src/util/bytes.js';
import { duplexPair } from '../_harness.js';
import { h2Server, readBodyText } from './_server.js';
import { FLAG, FRAME, H2_ERROR, SETTINGS } from '../../src/http2/constants.js';
import {
  goawayFrame,
  parseGoaway,
  readFrame,
  rstStreamFrame,
  serializeFrame,
  settingsFrame,
  windowUpdateFrame,
} from '../../src/http2/frames.js';
import { encodeHeaderBlock } from '../../src/http2/hpack.js';

const enc = new TextEncoder();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function connect(opts = {}) {
  const { a, b } = duplexPair();
  const server = h2Server(b, opts.server);
  const conn = new Http2Connection(a, opts.client);
  return { conn, server };
}
const awaitRequest = (server, streamId) =>
  server.waitForFrame((f) => f.type === FRAME.HEADERS && f.streamId === streamId);

const GET = { method: 'GET', scheme: 'https', authority: 'h', path: '/', headers: [] };

// A header block arrives as HEADERS plus any number of CONTINUATION frames and is only decodable
// once the last one lands, so the fragments have to be held. maxHeaderListSize bounds the DECODED
// list and is therefore only reachable after the whole block is already in memory — a peer that
// simply never sets END_HEADERS never reaches it. That is the CONTINUATION flood, the class behind
// CVE-2024-27316 and its siblings, and on a Worker with a fixed memory ceiling it is the cheapest
// way for a hostile origin to kill the isolate.
test('a CONTINUATION flood is refused instead of buffered without bound', async () => {
  const { conn, server } = connect({ client: { maxHeaderBlockBytes: 64 * 1024 } });
  const reqP = conn.request(GET);
  reqP.catch(() => {});
  await awaitRequest(server, 1);

  // HEADERS without END_HEADERS opens a continuation run the server never closes.
  await server.sendRaw(serializeFrame(FRAME.HEADERS, 0, 1, new Uint8Array(0)));
  const chunk = new Uint8Array(16384);
  for (let i = 0; i < 64; i++) {
    // 64 x 16 KiB = 1 MiB against a 64 KiB cap. Stop as soon as the connection has died, which is
    // the point: a client still accepting frames here is the vulnerability.
    if (conn._fatal) break;
    // The write itself rejects once the client tears the transport down, since both ends share the
    // duplex. That is the harness reporting success, not a failure to assert on.
    try {
      await server.sendRaw(serializeFrame(FRAME.CONTINUATION, 0, 1, chunk));
    } catch {
      break;
    }
  }
  await sleep(30);

  assert.ok(conn._fatal, 'the connection accepted an unbounded header block');
  assert.equal(conn._fatal.code, 'HTTP2_PROTOCOL');
  assert.match(conn._fatal.message, /byte cap/);
  assert.equal(conn._continuation, null, 'fragments are still held after the refusal');
  await assert.rejects(reqP);
  await conn.close();
});

// The cap above bounded PAYLOAD bytes, and the flood that mattered costs none.
//
// A CONTINUATION frame may carry a zero-length payload: legal per RFC 9113, useless, and nine bytes
// on the wire. It added 0 to the byte counter while still pushing a Uint8Array and its ArrayBuffer
// onto the fragment list, so the counter sat at 0 forever, `0 <= cap` held forever, END_HEADERS
// never arrived, and the array grew until the isolate died. The sibling test above passed the whole
// time, because its proof-of-concept happened to use 16 KiB chunks.
//
// The fix charges every fragment a fixed overhead, so a frame that carries nothing still costs
// something. This test sends the payload-free version of exactly the same attack.
test('a CONTINUATION flood made of zero-length frames is refused too', async () => {
  const { conn, server } = connect({ client: { maxHeaderBlockBytes: 64 * 1024 } });
  const reqP = conn.request(GET);
  reqP.catch(() => {});
  await awaitRequest(server, 1);

  await server.sendRaw(serializeFrame(FRAME.HEADERS, 0, 1, new Uint8Array(0)));
  const empty = new Uint8Array(0);
  // 64 KiB of cap at 256 charged bytes per frame is 256 frames; 4096 is ample headroom and still
  // finite, so a client that never refuses fails this test by exhausting the loop rather than by
  // hanging it.
  let sent = 0;
  for (let i = 0; i < 4096; i++) {
    if (conn._fatal) break;
    try {
      await server.sendRaw(serializeFrame(FRAME.CONTINUATION, 0, 1, empty));
      sent++;
    } catch {
      break;
    }
  }
  await sleep(30);

  assert.ok(conn._fatal, `the connection buffered ${sent} zero-length CONTINUATION frames unbounded`);
  assert.equal(conn._fatal.code, 'HTTP2_PROTOCOL');
  assert.match(conn._fatal.message, /byte cap/);
  assert.equal(conn._continuation, null, 'fragments are still held after the refusal');
  await assert.rejects(reqP);
  await conn.close();
});

// A server may answer before the client has finished uploading, so the remote half can end while
// the local half is still in flight. Every other place that ends a half re-checks whether both are
// done; the local-end path in _sendBody did not, so the stream stayed registered for the life of
// the connection — an unbounded leak driven entirely by the peer's timing.
test('a stream is released when the local half ends last, not only when the remote does', async () => {
  const { conn, server } = connect();
  // 70000 > the default 65535 connection send window, so the upload MUST block mid-body whatever
  // happens with SETTINGS. Deterministic, not a timing guess.
  const reqP = conn.request({
    ...GET,
    method: 'POST',
    headers: [['content-length', '70000']],
    body: new Uint8Array(70000),
  });
  await awaitRequest(server, 1);

  // The complete response arrives while the client is still blocked on the connection window.
  await server.sendResponse(1, [{ name: ':status', value: '200' }], { endStream: true });
  const res = await reqP;
  assert.equal(res.status, 200);
  assert.equal(await res.body.completed, true);
  assert.equal(conn.activeStreams, 1, 'the upload has not finished, so the stream is still live');

  await server.sendWindowUpdate(0, 1_000_000);
  await server.sendWindowUpdate(1, 1_000_000);
  await sleep(40);

  const req = server.requests.get(1);
  assert.equal(
    req.body.reduce((s, c) => s + c.byteLength, 0),
    70000,
    'the client did not finish sending its body',
  );
  assert.equal(req.ended, true, 'the final DATA frame did not carry END_STREAM');
  assert.equal(conn.activeStreams, 0, 'both halves ended but the stream was never released');
  await conn.close();
});

// RFC 9113 s8.1.1: a message whose DATA disagrees with its declared content-length is malformed.
// h1 gets this from its framing; h2 declares the length in a header and delimits with END_STREAM,
// so the two can disagree — and a body that silently differs from what it declared is exactly the
// ambiguity this package refuses everywhere else.
test('a body longer than its content-length is refused', async () => {
  const { conn, server } = connect();
  const reqP = conn.request(GET);
  await awaitRequest(server, 1);
  await server.sendResponse(1, [
    { name: ':status', value: '200' },
    { name: 'content-length', value: '3' },
  ]);
  const res = await reqP;
  await server.sendData(1, enc.encode('hello world'), true); // 11 bytes against a declared 3

  await assert.rejects(
    () => readBodyText(res.body),
    (e) => e.code === 'HTTP2_PROTOCOL' && /content-length/.test(e.message),
    'eleven bytes were delivered under a declared content-length of three',
  );
  await conn.close();
});

test('a body shorter than its content-length is refused', async () => {
  // The other direction, and the more dangerous one: a truncated body that ends cleanly would
  // otherwise reach the caller as a complete response.
  const { conn, server } = connect();
  const reqP = conn.request(GET);
  await awaitRequest(server, 1);
  await server.sendResponse(1, [
    { name: ':status', value: '200' },
    { name: 'content-length', value: '64' },
  ]);
  const res = await reqP;
  await server.sendData(1, enc.encode('short'), true);

  await assert.rejects(
    () => readBodyText(res.body),
    (e) => e.code === 'HTTP2_PROTOCOL' && /content-length/.test(e.message),
    'a truncated body was accepted as complete',
  );
  await conn.close();
});

test('a body that matches its content-length is delivered', async () => {
  // The control. Without it, the two tests above would still pass if content-length checking
  // simply rejected everything.
  const { conn, server } = connect();
  const reqP = conn.request(GET);
  await awaitRequest(server, 1);
  await server.sendResponse(1, [
    { name: ':status', value: '200' },
    { name: 'content-length', value: '11' },
  ]);
  const res = await reqP;
  await server.sendData(1, enc.encode('hello world'), true);
  assert.equal(await readBodyText(res.body), 'hello world');
  await conn.close();
});

// RFC 9113 s6.1: DATA is always associated with a stream, and a zero stream id MUST be a
// connection error. Absorbing it silently gave a peer a way to push bytes with no stream to charge
// them to.
// The content-length check above lived inline in the DATA/END_STREAM handler, so it guarded the one
// route a proof-of-concept had walked. Three other routes reach the same end state — the response
// half is over — and none of them had it. Each turned a declared length into a suggestion.
//
// These three are the bypasses. They now go through one door, `_endRecv`.

test('END_STREAM on the response HEADERS is checked against content-length', async () => {
  // "content-length: 500" with END_STREAM on the HEADERS frame declares a 500-byte body and
  // delivers none. It used to arrive as a complete, empty 200.
  const { conn, server } = connect();
  const reqP = conn.request(GET);
  reqP.catch(() => {});
  await awaitRequest(server, 1);
  await server.sendResponse(
    1,
    [{ name: ':status', value: '200' }, { name: 'content-length', value: '500' }],
    { endStream: true },
  );

  await assert.rejects(
    reqP,
    (e) => e.code === 'HTTP2_PROTOCOL' && /content-length/.test(e.message),
    'an empty body was accepted as a complete 500-byte response',
  );
  await conn.close();
});

test('a body terminated by trailers is checked against content-length', async () => {
  // Trailers are a normal, server-controlled way to end a body, so the bypass was one frame:
  // declare 64, send 5 without END_STREAM, then close the stream with a trailing HEADERS.
  const { conn, server } = connect();
  const reqP = conn.request(GET);
  await awaitRequest(server, 1);
  await server.sendResponse(1, [
    { name: ':status', value: '200' },
    { name: 'content-length', value: '64' },
  ]);
  const res = await reqP;
  await server.sendData(1, enc.encode('short'), false);
  await server.sendTrailers(1, [{ name: 'x-trailer', value: '1' }]);

  await assert.rejects(
    () => readBodyText(res.body),
    (e) => e.code === 'HTTP2_PROTOCOL' && /content-length/.test(e.message),
    'a truncated body ended by trailers was accepted as complete',
  );
  await conn.close();
});

test('conflicting repeated content-length fields are refused, not read as absent', async () => {
  // `Headers.get()` joins repeated fields with ", ", so two of them read back as "10, 20". That
  // failed the digits test and returned null — "no declared length" — which switched the check OFF
  // for exactly the response most likely to be probing for it. The docblock claimed some earlier
  // layer refused this. Nothing did.
  const { conn, server } = connect();
  const reqP = conn.request(GET);
  reqP.catch(() => {});
  await awaitRequest(server, 1);
  await server.sendResponse(1, [
    { name: ':status', value: '200' },
    { name: 'content-length', value: '10' },
    { name: 'content-length', value: '20' },
  ]);

  await assert.rejects(
    reqP,
    (e) => e.code === 'HTTP2_PROTOCOL' && /content-length/.test(e.message),
    'a response declaring two different lengths was accepted',
  );
  await conn.close();
});

test('HEAD and the bodiless statuses keep their content-length, as RFC 9110 s8.6 requires', async () => {
  // The exemptions, asserted so that closing the bypasses above cannot have broken them. For a
  // HEAD response content-length describes the body the request WOULD have produced, and 204/304
  // carry no body at all — in all three a zero-length arrival is correct, not a mismatch.
  for (const [req, status, cl] of [
    [{ ...GET, method: 'HEAD' }, '200', '4096'],
    [GET, '204', '0'],
    [GET, '304', '1234'],
  ]) {
    const { conn, server } = connect();
    const reqP = conn.request(req);
    await awaitRequest(server, 1);
    await server.sendResponse(
      1,
      [{ name: ':status', value: status }, { name: 'content-length', value: cl }],
      { endStream: true },
    );
    const res = await reqP;
    assert.equal(res.status, Number(status), `${req.method} ${status} was not delivered`);
    assert.equal(await readBodyText(res.body), '');
    await conn.close();
  }
});

test('DATA on stream 0 is a connection error', async () => {
  const { conn, server } = connect();
  const reqP = conn.request(GET);
  reqP.catch(() => {});
  await awaitRequest(server, 1);
  await server.sendRaw(serializeFrame(FRAME.DATA, 0, 0, enc.encode('junk on stream 0')));
  await sleep(30);

  assert.ok(conn._fatal, 'DATA on stream 0 did not fail the connection');
  assert.equal(conn._fatal.code, 'HTTP2_PROTOCOL');
  assert.match(conn._fatal.message, /stream 0/);
  await assert.rejects(reqP);
  await conn.close();
});

// The window a connection ADVERTISES and the window it ACCOUNTS FOR have to be the same number.
//
// They were two independent options. `settings` set what the peer was told; `initialWindowSize` set
// what `_replenish` measured against, defaulting to 10 MiB. A profile advertising curl's real
// 64 KiB therefore ran a replenish threshold of 5 MiB that a 64 KiB window can never reach: the
// peer sends one window's worth, stops, and no WINDOW_UPDATE ever comes. Every response larger than
// the advertised window hangs until the idle deadline.
//
// `profiles.curl` gained curl 8.21.0's 65536 in 1.6.2 and this is exactly what it did to real
// downloads. The same shape as the dead `http2ConnectionWindow`: two places had to agree and
// nothing checked that they did.
test('a WINDOW_UPDATE actually goes out once half the advertised window is consumed', async () => {
  // Asserting that the body arrives is NOT enough: this harness's server does not enforce flow
  // control, so it keeps sending regardless and the body completes either way. That version of this
  // test passed against the broken build — the exact "passes on both sides of the fix" trap this
  // file's header warns about. What a real server waits for is the frame, so the frame is what this
  // asserts.
  const WINDOW = 16384;
  const { conn, server } = connect({ client: { settings: [[3, 100], [4, WINDOW], [2, 0]] } });
  const reqP = conn.request(GET);
  await awaitRequest(server, 1);
  await server.sendResponse(1, [{ name: ':status', value: '200' }]);
  const res = await reqP;

  const read = readBodyText(res.body);
  const seen = server.waitForFrame((f) => f.type === FRAME.WINDOW_UPDATE && f.streamId === 1);
  for (let i = 0; i < 4; i++) {
    await server.sendData(1, enc.encode('x'.repeat(WINDOW)), i === 3);
    await sleep(5);
  }
  // Against the broken build the threshold was half of 10 MiB, so this never arrives and the race
  // resolves to the timeout.
  const got = await Promise.race([seen.then(() => 'window-update'), sleep(300).then(() => 'nothing')]);
  assert.equal(got, 'window-update', 'no stream WINDOW_UPDATE was sent; a real peer would stall');
  assert.equal((await read).length, WINDOW * 4);
  await conn.close();
});

test('the advertised window is the one the replenish threshold uses', async () => {
  // The invariant behind the test above, asserted directly so a future refactor that reintroduces
  // two sources cannot pass by accident.
  const { conn } = connect({ client: { settings: [[3, 100], [4, 65536], [2, 0]] } });
  assert.equal(conn._ourInitialWindow, 65536);
  await conn.close();
});

// ------------------------------------------------------------------ Phase 1 security & protocol tests

test('HEADERS with priority subtracts 5 bytes from first frame budget so payload never exceeds peerMaxFrameSize', async () => {
  const { a, b } = duplexPair();
  const conn = new Http2Connection(a, {
    headersPriority: { exclusive: true, streamDependency: 0, weight: 255 },
  });
  const reader = new ByteReader(b.readable);
  await reader.readExactly(24, 'preface');
  await readFrame(reader); // SETTINGS
  await readFrame(reader); // WINDOW_UPDATE

  // Create a header block of length 16382 (<= 16384, but 16382 + 5 = 16387 > 16384!).
  // Use random-ish uncompressible ASCII value so Huffman won't shrink it unexpectedly.
  const bigVal = 'Z'.repeat(16370);
  const reqP = conn.request({
    ...GET,
    headers: [['x-pad', bigVal]],
  });
  reqP.catch(() => {});

  const f1 = await readFrame(reader, 16384);
  assert.equal(f1.type, FRAME.HEADERS);
  assert.ok(f1.payload.length <= 16384, `HEADERS payload ${f1.payload.length} exceeded 16384`);
  assert.equal(f1.flags & FLAG.END_HEADERS, 0, 'must split into CONTINUATION when priority pushes over maxFrameSize');
  const f2 = await readFrame(reader, 16384);
  assert.equal(f2.type, FRAME.CONTINUATION);
  assert.ok(f2.flags & FLAG.END_HEADERS);
  await conn.close();
});

test('maxBodyBytes cancels stream with LIMIT_BODY and credits connection window back', async () => {
  const { conn, server } = connect({ client: { initialWindowSize: 500, connectionWindow: 500 } });
  const reqP = conn.request({ ...GET, maxBodyBytes: 100 });
  await awaitRequest(server, 1);
  await server.sendResponse(1, [{ name: ':status', value: '200' }]);
  const res = await reqP;
  await server.sendData(1, new Uint8Array(60), false);
  await server.sendData(1, new Uint8Array(60), true); // 120 > 100

  await assert.rejects(
    () => readBodyText(res.body),
    (e) => e instanceof LimitError && e.code === codes.LIMIT_BODY,
  );
  // Connection remains healthy and connection window was credited back.
  const p2 = conn.request(GET);
  await awaitRequest(server, 3);
  await server.sendResponse(3, [{ name: ':status', value: '200' }], { endStream: true });
  assert.equal((await p2).status, 200);
  await conn.close();
});

test('cancelling/resetting streams with unread queued DATA credits connection window back', async () => {
  const { conn, server } = connect({ client: { initialWindowSize: 200, connectionWindow: 200 } });
  const reqP = conn.request(GET);
  await awaitRequest(server, 1);
  await server.sendResponse(1, [{ name: ':status', value: '200' }]);
  const res = await reqP;
  await server.sendData(1, new Uint8Array(150), false);
  await sleep(15);
  // Cancel WITHOUT reading the 150 queued bytes; connection WINDOW_UPDATE must be emitted (>= 100 threshold).
  const wu = server.waitForFrame((f) => f.type === FRAME.WINDOW_UPDATE && f.streamId === 0);
  await res.body.cancel();
  await wu;
  await conn.close();
});

test('receive window accuracy: peer overrunning advertised window before WINDOW_UPDATE fails and no WINDOW_UPDATE after recvEnded', async () => {
  const { conn, server } = connect({ client: { initialWindowSize: 100, connectionWindow: 200 } });
  const p1 = conn.request(GET);
  await awaitRequest(server, 1);
  await server.sendResponse(1, [{ name: ':status', value: '200' }]);
  const res1 = await p1;
  // Send 40 bytes (below threshold 50) and read them — NO stream WINDOW_UPDATE is sent yet.
  await server.sendData(1, new Uint8Array(40), false);
  const reader = res1.body.getReader();
  assert.equal((await reader.read()).value.byteLength, 40);
  // Peer now only has 60 bytes of advertised window left; sending 70 overruns it!
  await server.sendData(1, new Uint8Array(70), false);
  await assert.rejects(
    () => reader.read(),
    (e) => e.code === codes.HTTP2_FLOW_CONTROL,
  );

  // Separate stream: END_STREAM arrives before consumer drains; no stream WINDOW_UPDATE is sent.
  const p2 = conn.request(GET);
  await awaitRequest(server, 3);
  await server.sendResponse(3, [{ name: ':status', value: '200' }]);
  const res2 = await p2;
  await server.sendData(3, new Uint8Array(80), true);
  assert.equal((await readBodyText(res2.body)).length, 80);
  await sleep(20);
  const s3Updates = server.events.filter((e) => e.kind === 'window_update' && e.streamId === 3);
  assert.equal(s3Updates.length, 0, 'no WINDOW_UPDATE should be sent after recvEnded');
  await conn.close();
});

test('peer lowering SETTINGS_HEADER_TABLE_SIZE triggers Dynamic Table Size Update prefix on next request', async () => {
  const { a, b } = duplexPair();
  const conn = new Http2Connection(a, {});
  const reader = new ByteReader(b.readable);
  const writer = b.writable.getWriter();
  await reader.readExactly(24, 'preface');
  await readFrame(reader); // client SETTINGS
  await readFrame(reader); // client WINDOW_UPDATE

  // Server sends SETTINGS lowering HEADER_TABLE_SIZE to 256.
  await writer.write(settingsFrame([[SETTINGS.HEADER_TABLE_SIZE, 256]]));
  await readFrame(reader); // client SETTINGS ACK

  const reqP = conn.request(GET);
  reqP.catch(() => {});
  const hdr = await readFrame(reader);
  assert.equal(hdr.type, FRAME.HEADERS);
  assert.equal(hdr.payload[0] & 0xe0, 0x20, 'header block must start with Dynamic Table Size Update (0x20)');
  await conn.close();
});

test('SETTINGS_INITIAL_WINDOW_SIZE causing stream sendWindow > 2^31-1 fails connection with FLOW_CONTROL_ERROR', async () => {
  const { conn, server } = connect();
  const reqP = conn.request(GET);
  reqP.catch(() => {});
  await awaitRequest(server, 1);
  // Raise stream 1 send window to MAX_WINDOW, then raise SETTINGS_INITIAL_WINDOW_SIZE by +10 to overflow it.
  await server.sendWindowUpdate(1, 0x7fffffff - 65535);
  await server.sendSettings([[SETTINGS.INITIAL_WINDOW_SIZE, 65535 + 10]]);
  await sleep(20);
  assert.ok(conn._fatal);
  assert.equal(conn._fatal.code, codes.HTTP2_FLOW_CONTROL);
  await conn.close();
});

test('onDrain fires on GOAWAY without firing onClose; onClose fires once only on actual teardown', async () => {
  let drainCalls = 0;
  let closeCalls = 0;
  const { conn, server } = connect({
    client: {
      onDrain: () => { drainCalls++; },
      onClose: () => { closeCalls++; },
    },
  });
  const p1 = conn.request(GET);
  await awaitRequest(server, 1);
  await server.sendGoaway(1, H2_ERROR.NO_ERROR);
  await sleep(20);
  assert.equal(drainCalls, 1, 'onDrain must fire on GOAWAY');
  assert.equal(closeCalls, 0, 'onClose must NOT fire while draining');

  // Stream 1 still completes cleanly.
  await server.sendResponse(1, [{ name: ':status', value: '200' }], { endStream: true });
  assert.equal((await p1).status, 200);
  assert.equal(closeCalls, 0, 'onClose still waits until connection actually terminates');

  await conn.close();
  await conn.close();
  assert.equal(closeCalls, 1, 'onClose must fire at most once on teardown');
});

test('AbortSignal listener is removed when stream completes cleanly', async () => {
  const { conn, server } = connect();
  const ac = new AbortController();
  let removed = 0;
  const origRemove = ac.signal.removeEventListener.bind(ac.signal);
  ac.signal.removeEventListener = (...args) => {
    removed++;
    return origRemove(...args);
  };
  const p = conn.request({ ...GET, signal: ac.signal });
  await awaitRequest(server, 1);
  await server.sendResponse(1, [{ name: ':status', value: '200' }], { endStream: true });
  await p;
  assert.equal(removed, 1, 'abort listener must be removed on stream completion');
  await conn.close();
});

test('control-frame flood (>64 queued PINGs) terminates the connection', async () => {
  const { a, b } = duplexPair();
  // Create a slow writable that blocks writes so PING ACKs queue up.
  let releaseWrite;
  const blockedWritable = new WritableStream({
    write() {
      return new Promise((r) => {
        if (!releaseWrite) releaseWrite = r;
      });
    },
  });
  const conn = new Http2Connection({ readable: a.readable, writable: blockedWritable });
  const writer = b.writable.getWriter();
  await writer.write(settingsFrame([]));
  const ping = serializeFrame(FRAME.PING, 0, 0, new Uint8Array(8));
  for (let i = 0; i < 70; i++) {
    if (conn._fatal) break;
    try {
      await writer.write(ping);
    } catch {
      break;
    }
  }
  await sleep(20);
  assert.ok(conn._fatal, 'control-frame flood must fail the connection');
  assert.equal(conn._fatal.code, codes.HTTP2_PROTOCOL);
  if (releaseWrite) releaseWrite();
  await conn.close();
});

test('transport write error propagates to connection death instead of being swallowed', async () => {
  const { a } = duplexPair();
  const brokenWritable = new WritableStream({
    write() {
      throw new Error('broken pipe');
    },
  });
  const conn = new Http2Connection({ readable: a.readable, writable: brokenWritable });
  await sleep(20);
  assert.ok(conn._fatal, 'write failure must kill the connection');
  assert.equal(conn._fatal.code, codes.HTTP2_PROTOCOL);
  await conn.close();
});

test('protocol state checks: initial SETTINGS ACK, PRIORITY stream 0, GOAWAY non-zero & monotonic, idle frames, stream exhaustion', async () => {
  // 1. Initial server frame SETTINGS with ACK flag -> PROTOCOL_ERROR
  {
    const { a, b } = duplexPair();
    const conn = new Http2Connection(a);
    const reader = new ByteReader(b.readable);
    await reader.readExactly(24, 'preface');
    const w = b.writable.getWriter();
    await w.write(settingsFrame([], true));
    await sleep(20);
    assert.equal(conn._fatal?.code, codes.HTTP2_PROTOCOL);
    await conn.close();
  }
  // 2. PRIORITY on stream 0 -> PROTOCOL_ERROR
  {
    const { conn, server } = connect();
    await server.ready;
    await server.sendRaw(serializeFrame(FRAME.PRIORITY, 0, 0, new Uint8Array(5)));
    await sleep(20);
    assert.equal(conn._fatal?.code, codes.HTTP2_PROTOCOL);
    await conn.close();
  }
  // 3. GOAWAY on stream !== 0 -> PROTOCOL_ERROR
  {
    const { conn, server } = connect();
    await server.ready;
    await server.sendRaw(serializeFrame(FRAME.GOAWAY, 0, 1, new Uint8Array(8)));
    await sleep(20);
    assert.equal(conn._fatal?.code, codes.HTTP2_PROTOCOL);
    await conn.close();
  }
  // 4. Non-monotonic GOAWAY lastStreamId increase -> PROTOCOL_ERROR
  {
    const { conn, server } = connect();
    await server.ready;
    await server.sendGoaway(1, H2_ERROR.NO_ERROR);
    await server.sendGoaway(3, H2_ERROR.NO_ERROR);
    await sleep(20);
    assert.equal(conn._fatal?.code, codes.HTTP2_PROTOCOL);
    await conn.close();
  }
  // 5. Idle stream frames (DATA / RST_STREAM / WINDOW_UPDATE on unopened stream 99) -> PROTOCOL_ERROR
  for (const frame of [
    serializeFrame(FRAME.DATA, 0, 99, new Uint8Array(1)),
    rstStreamFrame(99, H2_ERROR.CANCEL),
    windowUpdateFrame(99, 10),
  ]) {
    const { conn, server } = connect();
    await server.ready;
    await server.sendRaw(frame);
    await sleep(20);
    assert.equal(conn._fatal?.code, codes.HTTP2_PROTOCOL);
    await conn.close();
  }
  // 6. Stream ID exhaustion in request()
  {
    const { conn } = connect();
    conn._nextStreamId = 0x80000001;
    assert.throws(() => conn.request(GET), (e) => e instanceof Http2Retryable);
    await conn.close();
  }
});

test('response header & body state validation: status < 100, 101, >8 1xx, bodiless DATA, control chars, trailer te, DATA/HEADERS after END_STREAM', async () => {
  // status < 100 and 101
  for (const badStatus of ['099', '101']) {
    const { conn, server } = connect();
    const p = conn.request(GET);
    await awaitRequest(server, 1);
    await server.sendResponse(1, [{ name: ':status', value: badStatus }], { endStream: true });
    await assert.rejects(p, (e) => e.code === codes.HTTP2_HEADER);
    await conn.close();
  }
  // > 8 interim 1xx responses
  {
    const { conn, server } = connect();
    const p = conn.request(GET);
    await awaitRequest(server, 1);
    for (let i = 0; i < 9; i++) {
      await server.sendResponse(1, [{ name: ':status', value: '103' }]);
    }
    await assert.rejects(p, (e) => e.code === codes.HTTP2_HEADER);
    await conn.close();
  }
  // Non-empty DATA on 204
  {
    const { conn, server } = connect();
    const p = conn.request(GET);
    await awaitRequest(server, 1);
    await server.sendResponse(1, [{ name: ':status', value: '204' }]);
    const res = await p;
    await server.sendData(1, enc.encode('illegal'), true);
    await assert.rejects(() => readBodyText(res.body), (e) => e.code === codes.HTTP2_PROTOCOL);
    await conn.close();
  }
  // Header value with CR/LF and non-token header name
  for (const badHdr of [{ name: 'x-ok', value: 'a\r\nb' }, { name: 'bad(name)', value: 'v' }]) {
    const { conn, server } = connect();
    const p = conn.request(GET);
    await awaitRequest(server, 1);
    await server.sendResponse(1, [{ name: ':status', value: '200' }, badHdr], { endStream: true });
    await assert.rejects(p, (e) => e.code === codes.HTTP2_HEADER);
    await conn.close();
  }
  // Trailer te !== 'trailers'
  {
    const { conn, server } = connect();
    const p = conn.request(GET);
    await awaitRequest(server, 1);
    await server.sendResponse(1, [{ name: ':status', value: '200' }]);
    const res = await p;
    await server.sendTrailers(1, [{ name: 'te', value: 'gzip' }]);
    await assert.rejects(() => readBodyText(res.body), (e) => e.code === codes.HTTP2_TRAILER);
    await conn.close();
  }
  // DATA after END_STREAM while upload keeps stream open (half-closed remote)
  {
    const { conn, server } = connect();
    const p = conn.request({ ...GET, method: 'POST', body: new Uint8Array(70000) });
    await awaitRequest(server, 1);
    await server.sendResponse(1, [{ name: ':status', value: '200' }], { endStream: true });
    await p;
    const rstP = server.waitForFrame((f) => f.type === FRAME.RST_STREAM && f.streamId === 1);
    await server.sendData(1, enc.encode('late'), false);
    const rst = await rstP;
    assert.equal(rst.streamId, 1);
    await conn.close();
  }
});

test('opts.settings honors custom SETTINGS_MAX_FRAME_SIZE and last-value-wins INITIAL_WINDOW_SIZE', async () => {
  const { conn, server } = connect({
    client: {
      settings: [
        [SETTINGS.INITIAL_WINDOW_SIZE, 1000],
        [SETTINGS.INITIAL_WINDOW_SIZE, 32768],
        [SETTINGS.MAX_FRAME_SIZE, 32768],
      ],
    },
  });
  assert.equal(conn._ourInitialWindow, 32768);
  assert.equal(conn._ourMaxFrameSize, 32768);
  const p = conn.request(GET);
  await awaitRequest(server, 1);
  await server.sendResponse(1, [{ name: ':status', value: '200' }]);
  const res = await p;
  // Server sends a 20000-byte DATA frame (> 16384 default, <= 32768 advertised).
  await server.sendData(1, new Uint8Array(20000).fill(65), true);
  assert.equal((await readBodyText(res.body)).length, 20000);
  await conn.close();
});
