// Fingerprint profiles: one coherent identity, or a refusal that says why.
//
// The problem a profile solves is not configurability — every field was already configurable. It is
// that nothing stopped a caller assembling a Chrome User-Agent on top of curl's TLS and curl's
// HTTP/2, which is a combination no real client produces and a detector reads instantly. Making
// every knob adjustable, as 1.2.0 did, made that easier rather than harder.

import test from 'node:test';
import assert from 'node:assert/strict';
import { Client } from '../src/client.js';
import { profiles, applyProfile } from '../src/profiles.js';
import { CURL_HEADER_ORDER } from '../src/client/header-order.js';
import { fakeNetwork, sequenceServer, response } from './_fakenet.js';

test('the curl profile supplies every layer at once', () => {
  const c = new Client({ profile: profiles.curl });
  assert.equal(c.options.tls.grease, false, 'curl does not GREASE');
  assert.deepEqual(c.options.headerOrder, CURL_HEADER_ORDER);
  // 65536, captured from curl 8.21.0 — the build this profile's TLS half comes from. curl 8.7.1
  // sent 10485760 and this profile carried that value while claiming 8.21.0's ClientHello.
  assert.deepEqual(c.options.http2Settings, [[3, 100], [4, 65536], [2, 0]]);
  assert.deepEqual(c.options.http2PseudoHeaderOrder, [':method', ':scheme', ':authority', ':path']);
});

test('an explicit option wins over the profile', () => {
  // Otherwise a profile could not be adjusted, only accepted whole — and a caller who names a
  // field meant to name it.
  const c = new Client({ profile: profiles.curl, headerOrder: ['host', '*'], tls: { grease: 42 } });
  assert.deepEqual(c.options.headerOrder, ['host', '*']);
  assert.equal(c.options.tls.grease, 42);
  // Fields the caller did not name still come from the profile.
  assert.deepEqual(c.options.tls.alpn, ['h2', 'http/1.1']);
});

test('a profile is REFUSED when it declares what this package cannot perform', () => {
  // Chromium offers ChaCha20 and X25519MLKEM768, and this package implements neither. A
  // ClientHello is an offer: a server may take either, and a client that then cannot complete the
  // handshake has traded a fingerprint mismatch for a dead connection. Silently dropping them
  // would rebuild the split identity the profile exists to prevent.
  let err;
  try {
    new Client({ profile: profiles.chrome });
  } catch (e) {
    err = e;
  }
  assert.ok(err, 'the chrome profile was accepted');
  assert.equal(err.code, 'CONFIG_INVALID');
  // http2:captured is gone from the list — Chrome's h2 preface WAS captured (Chrome 150 driven at
  // this package's own TLS server with --ignore-certificate-errors, no root CA installed anywhere).
  // What remains is only what this package cannot yet PERFORM, which is the kind of gap that makes
  // an offer dishonest rather than merely incomplete.
  for (const need of ['cipher:chacha20', 'group:x25519mlkem768', 'decoder:br']) {
    assert.ok(err.message.includes(need), `the refusal does not name ${need}`);
  }
});

test('the refusal clears once the missing pieces are injected', () => {
  const stub = () => {};
  const c = new Client({
    profile: profiles.chrome,
    decoders: { br: stub, zstd: stub },
    ciphers: { chacha20: stub },
    groups: { x25519mlkem768: stub },
  });
  assert.equal(c.options.tls.extensionOrder, 'shuffle', 'Chromium shuffles; the profile must say so');
  assert.equal(c.options.tls.grease, true);
});

test('profile headers are defaults, not overrides', async () => {
  const server = sequenceServer([response({ body: 'ok' }), response({ body: 'ok' })]);
  const net = fakeNetwork(server.handler);
  const client = new Client({ connect: net.connect, forceTunnel: true, profile: profiles.curl });

  await client.fetch('http://origin.example/');
  assert.equal(server.seen[0].headers.get('user-agent'), 'curl/8.21.0');

  await client.fetch('http://origin.example/', { headers: [['User-Agent', 'mine/1']] });
  assert.equal(server.seen[1].headers.get('user-agent'), 'mine/1', 'the profile overrode the caller');
  await client.close();
});

test('a malformed profile is rejected rather than partly applied', () => {
  assert.throws(() => applyProfile({ profile: { tls: {} } }), (e) => e.code === 'CONFIG_INVALID');
  assert.throws(() => applyProfile({ profile: 'curl' }), (e) => e.code === 'CONFIG_INVALID');
  // No profile at all is not an error; it is the default.
  assert.deepEqual(applyProfile({ a: 1 }), { a: 1 });
});

test('built-in profile alpn arrays are frozen', () => {
  assert.ok(Object.isFrozen(profiles.curl.tls.alpn));
  assert.ok(Object.isFrozen(profiles.chrome.tls.alpn));
});

test('applyProfile fails closed on unknown requires prefixes and explicit null overrides', async () => {
  assert.throws(
    () => applyProfile({ profile: { name: 'custom', requires: ['mystery:foo'] } }),
    (e) => e.code === 'CONFIG_INVALID' && e.message.includes('mystery:foo'),
  );
  const { chrome } = await import('../src/profile/chrome.js');
  assert.throws(
    () => applyProfile({ profile: chrome, ciphers: { chacha20: null } }),
    (e) => e.code === 'CONFIG_INVALID' && e.message.includes('cipher:chacha20'),
  );
});

test('applyProfile strips h2 from profile tls.alpn when http2 is false unless tls.alpn is explicit', () => {
  const h1 = applyProfile({ profile: profiles.curl, http2: false });
  assert.deepEqual(h1.tls.alpn, ['http/1.1']);
  const explicit = applyProfile({
    profile: profiles.curl,
    http2: false,
    tls: { alpn: ['h2', 'http/1.1'] },
  });
  assert.deepEqual(explicit.tls.alpn, ['h2', 'http/1.1']);
});
