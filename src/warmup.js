// Opt-in JIT warmup: replay a recorded proxy CONNECT + TLS 1.3 handshake + HTTP/1.1 exchange
// through the real drivers without network I/O, timers, randomness, or platform streams.

import { openHttpConnect } from './proxy/http-connect.js';
import { connectTls } from './tls/connect.js';
import { buildClientHello, generateKeyShare } from './tls/handshake-messages.js';
import { TLS12, TLS13 } from './tls/constants.js';
import { verifyChain } from './trust/index.js';
import { ByteReader, concat, equal, utf8 } from './util/bytes.js';
import { serializeRequestHead } from './http1/request.js';
import { bodyFraming, readResponseHead } from './http1/response.js';
import { charsetFor, decodeText } from './client/decode.js';
import { WARMUP_FIXTURE, WARMUP_HOSTNAME, WARMUP_NOW } from './warmup-fixture.js';

const CONNECT_REPLY_BYTES = utf8('HTTP/1.1 200 Connection established\r\n\r\n');

function cannedReadable(chunks) {
  let i = 0;
  return {
    getReader: () => ({
      read: async () => {
        if (i < chunks.length) return { value: chunks[i++], done: false };
        throw new Error('warmup fixture exhausted: the recording and the replay disagree');
      },
      releaseLock() {},
      cancel: async () => {},
    }),
  };
}

function sinkWritable() {
  const written = [];
  return {
    written,
    getWriter: () => ({
      write: async (chunk) => {
        written.push(chunk);
      },
      close: async () => {},
      abort: async () => {},
      releaseLock() {},
    }),
  };
}

function preloadedReader(bytes) {
  const reader = new ByteReader(cannedReadable([]));
  reader.unshift(bytes);
  return reader;
}

async function step(name, fn) {
  try {
    return await fn();
  } catch (e) {
    if (e && typeof e === 'object' && e.warmupStage === undefined) e.warmupStage = name;
    throw e;
  }
}

/** Decode fixtures, import keys, and run the ClientHello drift check once per warmup() call. */
async function prepareReplay() {
  const F = WARMUP_FIXTURE;
  const hostname = WARMUP_HOSTNAME;
  const clientRandom = F.clientRandom();
  const legacySessionId = F.legacySessionId();
  const clientHello = F.clientHello();
  const serverBytes = F.serverBytes();
  const rootDer = F.rootDer();

  const fixedPair = await step('drift-check', async () => {
    const [clientPriv, clientPub] = await Promise.all([
      crypto.subtle.importKey('pkcs8', F.clientPrivPkcs8(), { name: 'X25519' }, false, ['deriveBits']),
      crypto.subtle.importKey('raw', F.clientPubRaw(), { name: 'X25519' }, true, []),
    ]);
    const pair = async () => ({ publicKey: clientPub, privateKey: clientPriv });
    const share = await generateKeyShare(0x001d, { generateKeyPair: pair });
    const probe = buildClientHello({
      hostname,
      keyShares: [share],
      random: clientRandom,
      legacySessionId,
      versions: [TLS13, TLS12],
    });
    if (!equal(probe.message, clientHello)) {
      throw new Error(
        'warmup fixture drift: buildClientHello no longer matches the recording; ' +
          'rerun scripts/gen-warmup-fixture.mjs',
      );
    }
    return pair;
  });

  return { hostname, fixedPair, clientRandom, legacySessionId, serverBytes, rootDer };
}

/** Run one full replay over pre-decoded fixture bytes and pre-imported keys. */
async function replayOnce({ hostname, fixedPair, clientRandom, legacySessionId, serverBytes, rootDer }) {
  await step('proxy-connect', async () => {
    const tunnel = await openHttpConnect({
      proxy: { protocol: 'http', hostname, port: 3128, username: 'warm', password: 'up' },
      target: { hostname, port: 443 },
      connect: () => ({
        readable: cannedReadable([CONNECT_REPLY_BYTES]),
        writable: sinkWritable(),
        opened: Promise.resolve({}),
        close: async () => {},
      }),
    });
    if (tunnel.socket == null) throw new Error('warmup: CONNECT replay produced no tunnel');
  });

  const tlsSink = sinkWritable();
  const session = await step('tls-handshake', () =>
    connectTls({
      transport: { readable: cannedReadable([serverBytes]), writable: tlsSink },
      hostname,
      verifyPeer: (chain, host) =>
        verifyChain({
          chain,
          hostname: host,
          trust: { mode: 'anchors', anchors: [rootDer] },
          now: WARMUP_NOW,
        }),
      options: { clientRandom, legacySessionId },
      deps: { generateKeyPair: fixedPair },
    }),
  );

  return step('http-exchange', async () => {
    const request = serializeRequestHead({
      method: 'GET',
      target: '/',
      headers: [
        ['host', hostname],
        ['accept', '*/*'],
        ['accept-encoding', 'gzip, deflate'],
        ['connection', 'keep-alive'],
      ],
    });
    await session.record.writeAppData(request);
    const plain = [];
    for (;;) {
      const chunk = await session.record.readAppData();
      if (chunk === null) break;
      plain.push(chunk);
    }
    const reader = preloadedReader(concat(plain));
    const head = await readResponseHead(reader);
    const framing = bodyFraming({ status: head.status, method: 'GET', headers: head.headers });
    if (framing.kind !== 'content-length') {
      throw new Error(`warmup: recorded response framing is ${framing.kind}, expected content-length`);
    }
    const body = await reader.readExactly(framing.length, 'warmup response body');
    const text = decodeText(body, charsetFor(head.headers.get('content-type'), body));
    return { status: head.status, bodyBytes: text.length, wrote: tlsSink.written.length };
  });
}

/**
 * @typedef {object} WarmupReport
 * @property {boolean} ok
 * @property {number} iterations
 * @property {string | null} error
 */

/**
 * Warm the hot path by replaying a recorded proxy + TLS + HTTP exchange. Never throws.
 * @param {{ iterations?: number }} [opts] replay count (default 5, clamped to 1..10)
 * @returns {Promise<WarmupReport>}
 */
export async function warmup({ iterations = 5 } = {}) {
  const n = Math.min(10, Math.max(1, Number.isFinite(iterations) ? Math.floor(iterations) : 5));
  let done = 0;
  try {
    const prepared = await prepareReplay();
    for (let i = 0; i < n; i++) {
      await replayOnce(prepared);
      done++;
    }
    return { ok: true, iterations: done, error: null };
  } catch (e) {
    const at = e && typeof e === 'object' && e.warmupStage ? `${e.warmupStage}: ` : '';
    return { ok: false, iterations: done, error: `${at}${e?.message ?? String(e)}` };
  }
}
