// The pool's job is small and its failure mode is severe: hand back a socket with unread bytes on
// it and the next request reads the previous response. Every test here is about the conditions
// under which a connection may be retained.

import test from 'node:test';
import assert from 'node:assert/strict';
import { ConnectionPool, poolKey } from '../src/pool.js';
import { rejectsWithCode } from './_harness.js';

const conn = (id) => {
  const c = { id, closed: 0 };
  c.close = async () => {
    c.closed++;
  };
  return c;
};

const base = { scheme: 'https:', hostname: 'h.example', port: 443, proxy: null, trust: undefined, tls: undefined };

test('a key separates origin, proxy, trust and tls options', () => {
  const k = poolKey(base);
  assert.notEqual(k, poolKey({ ...base, port: 8443 }));
  assert.notEqual(k, poolKey({ ...base, hostname: 'other.example' }));
  assert.notEqual(k, poolKey({ ...base, scheme: 'http:' }));
  assert.notEqual(
    k,
    poolKey({ ...base, proxy: { protocol: 'http', hostname: 'p.example', port: 8080 } }),
  );
  assert.equal(k, poolKey({ ...base, trust: { mode: 'system' } }), 'default trust is system');
});

test('different trust policies never share a connection', () => {
  // A peer validated under one policy must not silently satisfy another: reusing the socket would
  // mean the second policy was never actually applied to anything.
  const system = poolKey({ ...base, trust: { mode: 'system' } });
  const none = poolKey({ ...base, trust: { mode: 'none', insecureAcceptAnyCertificate: true } });
  const pinnedA = poolKey({ ...base, trust: { mode: 'pinned', pins: ['sha256/AAA='] } });
  const pinnedB = poolKey({ ...base, trust: { mode: 'pinned', pins: ['sha256/BBB='] } });
  assert.equal(new Set([system, none, pinnedA, pinnedB]).size, 4);
  // Pin order must not matter; the same set is the same policy.
  assert.equal(
    poolKey({ ...base, trust: { mode: 'pinned', pins: ['sha256/A=', 'sha256/B='] } }),
    poolKey({ ...base, trust: { mode: 'pinned', pins: ['sha256/B=', 'sha256/A='] } }),
  );
});

test('two different custom verifiers are two different policies', () => {
  const f = async () => {};
  const g = async () => {};
  assert.equal(
    poolKey({ ...base, trust: { mode: 'custom', verify: f } }),
    poolKey({ ...base, trust: { mode: 'custom', verify: f } }),
  );
  assert.notEqual(
    poolKey({ ...base, trust: { mode: 'custom', verify: f } }),
    poolKey({ ...base, trust: { mode: 'custom', verify: g } }),
  );
});

test('anchor sets are distinguished, and identical sets collide', () => {
  const a = poolKey({ ...base, trust: { mode: 'anchors', anchors: ['-----BEGIN A-----'] } });
  const b = poolKey({ ...base, trust: { mode: 'anchors', anchors: ['-----BEGIN B-----'] } });
  const a2 = poolKey({ ...base, trust: { mode: 'anchors', anchors: ['-----BEGIN A-----'] } });
  assert.notEqual(a, b);
  assert.equal(a, a2);
});

test('tls options are part of the key', () => {
  assert.notEqual(poolKey(base), poolKey({ ...base, tls: { alpn: ['http/1.1'] } }));
  // Option order must not create a spurious mismatch.
  assert.equal(
    poolKey({ ...base, tls: { a: 1, b: 2 } }),
    poolKey({ ...base, tls: { b: 2, a: 1 } }),
  );
});

test('take returns null on a cold pool and counts the miss', () => {
  const p = new ConnectionPool();
  assert.equal(p.take('k'), null);
  assert.equal(p.stats.misses, 1);
  assert.equal(p.stats.hits, 0);
});

test('an eligible connection round-trips and is reused most-recently-first', () => {
  const p = new ConnectionPool();
  const a = conn('a');
  const b = conn('b');
  assert.equal(p.release('k', a, true), true);
  assert.equal(p.release('k', b, true), true);
  assert.equal(p.idleCount, 2);
  // The newest is the one just proven alive, so it is handed out first.
  assert.equal(p.take('k'), b);
  assert.equal(p.take('k'), a);
  assert.equal(p.take('k'), null);
  assert.equal(p.idleCount, 0);
});

test('an ineligible connection is closed, never retained', async () => {
  const p = new ConnectionPool();
  const c = conn('c');
  assert.equal(p.release('k', c, false), false);
  assert.equal(p.idleCount, 0);
  await Promise.resolve();
  assert.equal(c.closed, 1, 'a connection that cannot be reused must be closed, not leaked');
  assert.equal(p.take('k'), null);
});

test('per-key capacity evicts the oldest rather than refusing the newest', async () => {
  const p = new ConnectionPool({ maxPerKey: 2 });
  const a = conn('a');
  const b = conn('b');
  const c = conn('c');
  p.release('k', a, true);
  p.release('k', b, true);
  p.release('k', c, true);
  assert.equal(p.idleCount, 2);
  assert.equal(p.stats.evicted, 1);
  await Promise.resolve();
  assert.equal(a.closed, 1, 'the evicted connection must be closed');
  assert.equal(p.take('k'), c);
  assert.equal(p.take('k'), b);
});

test('total capacity is enforced across keys', () => {
  const p = new ConnectionPool({ maxPerKey: 10, maxTotal: 2 });
  p.release('k1', conn(1), true);
  p.release('k2', conn(2), true);
  p.release('k3', conn(3), true);
  assert.ok(p.idleCount <= 2, `expected at most 2 idle, got ${p.idleCount}`);
});

test('keys do not leak into one another', () => {
  const p = new ConnectionPool();
  const a = conn('a');
  p.release('k1', a, true);
  assert.equal(p.take('k2'), null);
  assert.equal(p.take('k1'), a);
});

test('closeAll closes everything and the pool refuses further use', async () => {
  const p = new ConnectionPool();
  const a = conn('a');
  const b = conn('b');
  p.release('k1', a, true);
  p.release('k2', b, true);
  await p.closeAll();
  assert.equal(a.closed, 1);
  assert.equal(b.closed, 1);
  assert.equal(p.idleCount, 0);
  await rejectsWithCode(async () => p.take('k1'), 'POOL_CLOSED');
});

test('release after close discards rather than resurrecting the pool', async () => {
  const p = new ConnectionPool();
  await p.closeAll();
  const c = conn('c');
  assert.equal(p.release('k', c, true), false);
  await Promise.resolve();
  assert.equal(c.closed, 1);
});

test('a connection whose close() throws does not break the pool', async () => {
  const p = new ConnectionPool();
  const bad = {
    close: async () => {
      throw new Error('socket already reset');
    },
  };
  assert.equal(p.release('k', bad, false), false);
  await p.closeAll();
  await new Promise((r) => setTimeout(r, 0));
});

test('discard closes and counts', async () => {
  const p = new ConnectionPool();
  const c = conn('c');
  await p.discard(c);
  assert.equal(c.closed, 1);
  assert.equal(p.stats.discarded, 1);
});

test('stats track hits and misses honestly', () => {
  const p = new ConnectionPool();
  p.take('k');
  p.release('k', conn(1), true);
  p.take('k');
  p.take('k');
  assert.deepEqual(
    { hits: p.stats.hits, misses: p.stats.misses, released: p.stats.released },
    { hits: 1, misses: 2, released: 1 },
  );
});

// The pool key must separate connections along EVERY axis the certificate verifier reads, because
// a reused connection was validated once, under whatever policy was in force then. These cover the
// fields the fingerprint previously dropped: an external audit found that `system` ignored
// `revocation`, `pinned` ignored `anchors`, and `none` ignored `pins`, so two materially different
// policies produced one key and could share a socket.
//
// src/trust/index.js declares the per-mode field set by rejecting every other key (`forbidKeys`),
// and these assertions mirror those lists in both directions — different policy, different key;
// same policy, same key, or the pool would never hit at all.
test('the pool key separates trust policies that differ in revocation', () => {
  const base = { scheme: 'https:', hostname: 'a.example', port: 443, proxy: null, tls: null };
  const relaxed = poolKey({ ...base, trust: { mode: 'system' } });
  const strict = poolKey({ ...base, trust: { mode: 'system', revocation: 'require-staple' } });
  assert.notEqual(relaxed, strict, 'require-staple shared a key with the default policy');
  // The default is 'staple', so spelling it out must NOT split the pool.
  assert.equal(relaxed, poolKey({ ...base, trust: { mode: 'system', revocation: 'staple' } }));

  const anchors = [new Uint8Array([1, 2, 3])];
  assert.notEqual(
    poolKey({ ...base, trust: { mode: 'anchors', anchors } }),
    poolKey({ ...base, trust: { mode: 'anchors', anchors, revocation: 'require-staple' } }),
  );
});

test('the pool key separates pinned policies that differ in anchors', () => {
  const base = { scheme: 'https:', hostname: 'a.example', port: 443, proxy: null, tls: null };
  const pins = ['sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='];
  // Absent anchors means the system store — a different policy from custom anchors, not the same
  // one with a field missing.
  const viaSystem = poolKey({ ...base, trust: { mode: 'pinned', pins } });
  const viaCustom = poolKey({ ...base, trust: { mode: 'pinned', pins, anchors: [new Uint8Array([9])] } });
  assert.notEqual(viaSystem, viaCustom, 'pinning to custom anchors shared a key with the system store');
  assert.notEqual(
    viaCustom,
    poolKey({ ...base, trust: { mode: 'pinned', pins, anchors: [new Uint8Array([8])] } }),
  );
  assert.equal(viaSystem, poolKey({ ...base, trust: { mode: 'pinned', pins: [...pins] } }));
});

test("the pool key separates 'none' policies that differ in pins", () => {
  const base = { scheme: 'https:', hostname: 'a.example', port: 443, proxy: null, tls: null };
  // mode 'none' still ENFORCES pins when they are given — it skips path building, not pinning —
  // so pin-only trust with different pins is different trust.
  const a = poolKey({ ...base, trust: { mode: 'none', insecureAcceptAnyCertificate: true, pins: ['sha256/AAA='] } });
  const b = poolKey({ ...base, trust: { mode: 'none', insecureAcceptAnyCertificate: true, pins: ['sha256/BBB='] } });
  const none = poolKey({ ...base, trust: { mode: 'none', insecureAcceptAnyCertificate: true } });
  assert.notEqual(a, b, 'two different pin sets shared one key under mode none');
  assert.notEqual(a, none, 'pinned-but-unverified shared a key with wholly unverified');
});

test('global capacity evicts the oldest idle connection across ALL keys instead of dropping the newest', async () => {
  const p = new ConnectionPool({ maxPerKey: 10, maxTotal: 2 });
  const c1 = conn('1');
  const c2 = conn('2');
  const c3 = conn('3');
  assert.equal(p.release('k1', c1, true), true);
  assert.equal(p.release('k2', c2, true), true);
  assert.equal(p.release('k3', c3, true), true);
  assert.equal(p.idleCount, 2);
  assert.equal(p.stats.evicted, 1);
  assert.equal(p.stats.discarded, 0);
  await Promise.resolve();
  assert.equal(c1.closed, 1, 'oldest idle connection across keys must be evicted and closed');
  assert.equal(c3.closed, 0, 'newest proven-alive connection must be kept');
  assert.equal(p.take('k1'), null);
  assert.equal(p.take('k2'), c2);
  assert.equal(p.take('k3'), c3);
});

test('poolKey isolates proxy passwords (without exposing plaintext) and proxyConnection', () => {
  const p1 = { protocol: 'http', hostname: 'p.example', port: 8080, username: 'u', password: 'secret-one' };
  const p2 = { protocol: 'http', hostname: 'p.example', port: 8080, username: 'u', password: 'secret-two' };
  const k1 = poolKey({ ...base, proxy: p1 });
  const k2 = poolKey({ ...base, proxy: p2 });
  assert.notEqual(k1, k2, 'different proxy passwords must not share a pooled connection');
  assert.ok(!k1.includes('secret-one'), 'plaintext proxy password must not appear in poolKey');
  assert.ok(!k2.includes('secret-two'), 'plaintext proxy password must not appear in poolKey');

  const pcDefault = poolKey({ ...base, proxy: { protocol: 'http', hostname: 'p.example', port: 8080 } });
  const pcKeep = poolKey({ ...base, proxy: { protocol: 'http', hostname: 'p.example', port: 8080, proxyConnection: 'keep-alive' } });
  const pcClose = poolKey({ ...base, proxy: { protocol: 'http', hostname: 'p.example', port: 8080, proxyConnection: 'close' } });
  const pcNull = poolKey({ ...base, proxy: { protocol: 'http', hostname: 'p.example', port: 8080, proxyConnection: null } });
  assert.equal(pcDefault, pcKeep);
  assert.equal(new Set([pcDefault, pcClose, pcNull]).size, 3);
});

test('poolKey handles null anchors safely and distinguishes pre-parsed anchor objects', () => {
  assert.doesNotThrow(() => poolKey({ ...base, trust: { mode: 'anchors', anchors: null } }));
  const a1 = poolKey({ ...base, trust: { mode: 'anchors', anchors: [{ spkiDer: new Uint8Array([1, 2, 3]) }] } });
  const a2 = poolKey({ ...base, trust: { mode: 'anchors', anchors: [{ spkiDer: new Uint8Array([4, 5, 6]) }] } });
  const a3 = poolKey({ ...base, trust: { mode: 'anchors', anchors: [{ spki: { spkiDer: new Uint8Array([7, 8, 9]) } }] } });
  const a4 = poolKey({ ...base, trust: { mode: 'anchors', anchors: [{ raw: new Uint8Array([10, 11, 12]) }] } });
  assert.equal(new Set([a1, a2, a3, a4]).size, 4);
});

test('poolKey recursively canonicalises nested tls objects and Uint8Array values', () => {
  const k1 = poolKey({ ...base, tls: { nested: { b: 2, a: 1 }, buf: new Uint8Array([0x0a, 0x0b]) } });
  const k2 = poolKey({ ...base, tls: { buf: new Uint8Array([0x0a, 0x0b]), nested: { a: 1, b: 2 } } });
  const k3 = poolKey({ ...base, tls: { nested: { a: 1, b: 2 }, buf: new Uint8Array([0x0a, 0x0c]) } });
  assert.equal(k1, k2);
  assert.notEqual(k1, k3);
});
