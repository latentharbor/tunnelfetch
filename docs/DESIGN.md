# tunnelfetch — Architecture, Security Invariants & Performance Notes

## 1. Architecture Overview

`tunnelfetch` implements a complete zero-dependency, Fetch-shaped HTTP/1.1 + HTTP/2 client over userland TLS 1.2/1.3 and HTTP CONNECT / SOCKS5 proxies for runtimes exposing only raw TCP sockets.

```text
Client (pool, cookies, redirects, decode, H2 dial coalescing, deadlines)
  ├── Transport (target validation, native-fetch eligibility, proxy dialing)
  │     └── Proxy (direct / HTTP CONNECT / SOCKS5 + unified AbortSignal dialer)
  ├── TLS 1.3 / 1.2 (RecordLayer, AEAD, KeySchedule, HRR/GREASE, TicketStore)
  │     └── Trust / PKI (DER, X.509, bounded DFS Path Validator, OCSP + Must-Staple, Sync Roots)
  └── Framing
        ├── HTTP/1.1 (shared grammar, request serializer, response/chunked parser)
        └── HTTP/2 (multiplexed streams, flow control, O(1) HPACK + 4-bit DFA Huffman)
```

## 2. Core Security Invariants

1. **Fail-Closed Trust & PKI**:
   - `mode: 'none'` requires explicit `insecureAcceptAnyCertificate: true`; when combined with `pins`, pins match **only the leaf** authenticating the TLS handshake (`[chain[0]]`), never unverified wire intermediates.
   - `NameConstraints.excludedSubtrees` rejects wildcard SANs (`*.rest`) overlapping any excluded subtree.
   - RSA keys require `2048 <= modulusBits <= 8192` and odd `publicExponent >= 3`.
   - Bounded DFS path building caps chain length (`16`), total asymmetric verifications (`24`), and OCSP attached certs (`8`), eliminating CPU amplification DoS while supporting cross-signed chains.
   - RFC 7633 OCSP Must-Staple (`1.3.6.1.5.5.7.1.24`, feature `5`) upgrades revocation to mandatory stapling automatically.
2. **Protocol & Smuggling Boundaries**:
   - TLS 1.3 `CertificateVerify` forbids RSASSA-PKCS1-v1_5 and unoffered schemes; HRR/ServerHello/EncryptedExtensions enforce RFC 8446 §4.2 extension allowlists; record layer forbids interleaving non-handshake records inside fragmented handshake messages and caps `NewSessionTicket` floods (`16`).
   - HTTP/1 rejects duplicate or non-final `Transfer-Encoding: chunked` and C0/DEL control bytes in chunk extensions.
   - HTTP/2 enforces `maxBodyBytes` (default 32 MiB) on every response body, accounts for the 5-byte `PRIORITY` prefix against `SETTINGS_MAX_FRAME_SIZE`, uses exact 1:1 octet lengths in HPACK dynamic tables, credits connection flow-control windows on stream cancellation/reset, and caps pending control-frame ACKs (`64`).
   - HTTP CONNECT validates `Proxy-Connection` and target hostnames against CRLF/control injection; `targetFromUrl` checks URL schemes before ports; `parseProxy` uses a private `Symbol` brand instead of `Object.isFrozen`.
3. **Client Isolation & Resource Bounds**:
   - `nativeFetchCanServe` never silently bypasses `cookies`, `timeouts`, `maxBodyBytes`, `decoders`, `decompress`, `headerOrder`, `profileHeaders`, `http2: false`, or `signal`.
   - `poolKey` isolates by hashed proxy password, `proxyConnection`, anchor digests, and canonicalized TLS config.
   - `CookieJar` enforces RFC 6265bis "Leave Secure Cookies Alone", 4096-byte per-cookie limits, and unambiguous domain/path/name indexing.
   - `Content-Encoding` chains are capped at 5 layers; Brotli/Zstd WASM decoders lazily instantiate and drop linear memory above 4 MiB on release.

## 3. Performance & Cloudflare Workers Cost Architecture

- **Zero-Copy Framing & Direct TLS Bypass**: `BYOB_PULL_BYTES = 16896` fits full TLS 1.3 (16,406 B) and TLS 1.2 (16,413 B) records in one BYOB read; `ByteReader.tryTake()` avoids async/Promise hops for buffered records & HTTP/2 frames; `Client` and `Http2Connection` pull/write directly against `RecordLayer.readAppData()` / `writeAppData()` so `plaintextDuplex()` streams are never allocated on the hot path.
- **Zero Extra Deadline Stream & Zero Timer Churn**: `DeadlineController` is fused directly into HTTP/1 (`readResponseBody`/`decodeChunked`) and HTTP/2 stream pulls (removing the `withIdleDeadline` `ReadableStream` hop completely) and coalesces same-slice / coarse-window `touch()` calls on real timers.
- **Mathematically Safe Native Decode Fast Path**: Single-layer `gzip`/`deflate` responses with verified `Content-Length <= floor(maxBodyBytes / 1032)` (RFC 1951 maximum expansion ratio) automatically take the native `IdentityTransformStream` zero-JS-wrapper path with zero weakening of the decompression-bomb guard.
- **Cross-Invocation TLS 1.3 Resumption**: Sharing a module-scope `TicketStore` via `new Client({ tickets })` persists pure-data PSK tickets across Worker invocations (where TCP sockets cannot cross request contexts) without being cleared by `client.close()`, skipping full certificate chain verification on warm isolates.
- **Fast PKI & HTTP/2**: Synchronous FNV-1a root indexing with per-root anchor memoization, isolate-level `CryptoKey` LRU cache (256 entries), cached TLS 1.3 constant `earlySecret`/`derived`, PRK `CryptoKey` reuse, 4-bit nibble DFA Huffman decode, single-pass 32-bit integer Huffman encode, `O(1)` HPACK ring buffer & static `Map`, single-allocation `frames.js`, and cold-origin HTTP/2 dial coalescing.

## 4. Future Evolution: Sans-I/O Core

For an unconstrained v2 rewrite targeting maximum edge throughput, the primary structural leap is collapsing the 7 nested `ReadableStream` layers into a synchronous **Sans-I/O** state-machine pipeline (`Proxy -> TLS -> H1/H2 -> Decompress`) driven by a single `ConnectionLoop`, single `TimerWheel`, and single `AbortController` — or fusing the entire data plane (ChaCha20 + record framing + H2/HPACK + Brotli/Zstd + `maxBodyBytes`) inside one unified `no_std` Rust WASM linear memory arena so payload bytes cross the JS/WASM boundary only twice end-to-end.
