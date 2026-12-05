// Certificate identity matching (RFC 6125 / RFC 9110 s4.3.4) and name-subtree predicates.
// Fail-closed: SAN-only (CN is never consulted), no IDNA guessing (A-labels only), strict wildcards.

import { CertificateError, ConfigError, codes } from '../errors.js';
import { equal, toHex } from '../util/bytes.js';

// ------------------------------------------------------------------ IP literal parsing

/** Strict dotted-quad IPv4 (no leading zeros). */
function parseIpv4(text) {
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const p = parts[i];
    if (!/^[0-9]{1,3}$/.test(p) || (p.length > 1 && p[0] === '0')) return null;
    const v = Number(p);
    if (v > 255) return null;
    out[i] = v;
  }
  return out;
}

/** RFC 4291 s2.2 IPv6 literal (no zone indices). */
function parseIpv6(text) {
  if (text.includes('%')) return null;
  const halves = text.split('::');
  if (halves.length > 2) return null;

  const parseRun = (run, isTail) => {
    if (run === '') return [];
    const groups = [];
    const parts = run.split(':');
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i];
      if (p === '') return null;
      if (p.includes('.')) {
        if (!isTail || i !== parts.length - 1) return null;
        const v4 = parseIpv4(p);
        if (!v4) return null;
        groups.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(p)) return null;
        groups.push(parseInt(p, 16));
      }
    }
    return groups;
  };

  let groups;
  if (halves.length === 2) {
    const left = parseRun(halves[0], false);
    const right = parseRun(halves[1], true);
    if (!left || !right) return null;
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    groups = [...left, ...new Array(missing).fill(0), ...right];
  } else {
    groups = parseRun(text, true);
    if (!groups || groups.length !== 8) return null;
  }
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    out[i * 2] = groups[i] >> 8;
    out[i * 2 + 1] = groups[i] & 0xff;
  }
  return out;
}

/**
 * Parse an IP literal (IPv4 dotted-quad or IPv6, optionally `[bracketed]` for IPv6 only).
 * @param {string} text
 * @returns {Uint8Array | null}
 */
export function parseIp(text) {
  if (text.startsWith('[') && text.endsWith(']')) {
    const inner = text.slice(1, -1);
    return inner.includes(':') ? parseIpv6(inner) : null;
  }
  if (text.includes(':')) return parseIpv6(text);
  if (/^[0-9.]+$/.test(text)) return parseIpv4(text);
  return null;
}

// ------------------------------------------------------------------ hostname handling

const isAscii = (s) => /^[\x21-\x7e]*$/.test(s);
const isLdhHost = (s) => /^[A-Za-z0-9.-]+$/.test(s);

function normalizeHostname(hostname) {
  if (typeof hostname !== 'string' || hostname.length === 0) {
    throw new ConfigError(codes.CONFIG_INVALID, 'hostname to verify must be a non-empty string');
  }
  if (hostname.includes('\0')) {
    throw new ConfigError(codes.CONFIG_INVALID, 'hostname contains a NUL byte');
  }
  const ip = parseIp(hostname);
  if (ip) return { ip, host: hostname };
  const hadTrailingDot = hostname.endsWith('.');
  const host = hadTrailingDot ? hostname.slice(0, -1) : hostname;
  if (host.length === 0) {
    throw new ConfigError(codes.CONFIG_INVALID, `hostname "${hostname}" has no labels`);
  }
  if (!isAscii(host)) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      `hostname "${hostname}" is not ASCII; IDNA is not implemented — pass the A-label (punycode) form`,
    );
  }
  if (host.endsWith('.')) {
    throw new ConfigError(codes.CONFIG_INVALID, `hostname "${hostname}" has a trailing empty label`);
  }
  if (hadTrailingDot && parseIpv4(host) !== null) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      `hostname "${hostname}" is an IPv4 literal with a trailing dot`,
    );
  }
  if (host.includes('..')) {
    throw new ConfigError(codes.CONFIG_INVALID, `hostname "${hostname}" contains an empty label`);
  }
  if (host.includes('*') || !isLdhHost(host)) {
    throw new ConfigError(
      codes.CONFIG_INVALID,
      `hostname "${hostname}" contains invalid DNS hostname characters`,
    );
  }
  return { ip: null, host: host.toLowerCase() };
}

/** Match one SAN dNSName against the lowercased ASCII query host (zero array allocations). */
function dnsNameMatches(san, host) {
  if (san.length === 0 || host.startsWith('.') || san.includes('\0') || !isAscii(san)) return false;
  const s = san.toLowerCase();
  if (!s.includes('*')) {
    if (s.startsWith('.') || s.endsWith('.') || s.includes('..')) return false;
    return s === host;
  }
  // Wildcard must be the entire leftmost label, backed by >= 2 non-empty labels, matching 1 label.
  if (!s.startsWith('*.')) return false;
  const rest = s.slice(2);
  if (rest.includes('*') || rest.startsWith('.') || rest.endsWith('.') || rest.includes('..')) {
    return false;
  }
  if (rest.indexOf('.') < 0) return false;
  const dot = host.indexOf('.');
  if (dot <= 0) return false;
  return host.length === dot + 1 + rest.length && host.endsWith(rest);
}

const describeIp = (bytes) =>
  bytes.byteLength === 4 ? Array.from(bytes).join('.') : toHex(bytes).replace(/(....)(?=.)/g, '$1:');

/**
 * Verify that `cert` matches `hostname`. Throws CERT_NAME_MISMATCH on any non-match.
 * @param {import('./x509.js').Certificate} cert
 * @param {string} hostname DNS name (A-label form) or IP literal
 * @returns {void}
 */
export function matchesIdentity(cert, hostname) {
  const { ip, host } = normalizeHostname(hostname);
  const san = cert.subjectAltNames;
  if (!san.present) {
    throw new CertificateError(
      codes.CERT_NAME_MISMATCH,
      `certificate "${cert.subject.text}" has no subjectAltName extension; ` +
        'the Common Name is never consulted, so it cannot match any identity',
      { hostname, subject: cert.subject.text },
    );
  }
  if (ip) {
    for (const entry of san.ip) {
      if (equal(entry, ip)) return;
    }
    const listed = san.ip.length ? san.ip.map(describeIp).join(', ') : 'none';
    throw new CertificateError(
      codes.CERT_NAME_MISMATCH,
      `IP address ${hostname} does not match certificate "${cert.subject.text}" ` +
        `(iPAddress entries: ${listed})`,
      { hostname, subject: cert.subject.text },
    );
  }
  for (const entry of san.dns) {
    if (dnsNameMatches(entry, host)) return;
  }
  const listed = san.dns.length ? san.dns.join(', ') : 'none';
  throw new CertificateError(
    codes.CERT_NAME_MISMATCH,
    `hostname "${hostname}" does not match certificate "${cert.subject.text}" ` +
      `(dNSName entries: ${listed})`,
    { hostname, subject: cert.subject.text },
  );
}

// ------------------------------------------------------------------ name-constraint predicates

/**
 * RFC 5280 s4.2.1.10 dNSName subtree match at a label boundary.
 * @param {string} name
 * @param {string} base
 * @returns {boolean}
 */
export function dnsWithinSubtree(name, base) {
  const n = name.toLowerCase();
  const b = base.toLowerCase();
  if (b === '') return true;
  if (b.startsWith('.')) return n.length > b.length && n.endsWith(b);
  return n === b || n.endsWith(`.${b}`);
}

/**
 * Check whether a SAN dNSName violates an excluded dNSName subtree.
 * Rejects both direct subtree membership and wildcards `*.rest` that cover any excluded name.
 * @param {string} name
 * @param {string} base
 * @returns {boolean}
 */
export function dnsExcludedBySubtree(name, base) {
  if (dnsWithinSubtree(name, base)) return true;
  const n = name.toLowerCase();
  if (!n.startsWith('*.') || n.length <= 2) return false;
  const rest = n.slice(2);
  const b = base.toLowerCase();
  const bare = b.startsWith('.') ? b.slice(1) : b;
  return bare.length > rest.length + 1 && bare.endsWith(`.${rest}`);
}

/**
 * iPAddress subtree match: same address family and `(ip & mask) === (addr & mask)`.
 * @param {Uint8Array} ip
 * @param {Uint8Array} addr
 * @param {Uint8Array} mask
 * @returns {boolean}
 */
export function ipWithinSubtree(ip, addr, mask) {
  if (ip.byteLength !== addr.byteLength || addr.byteLength !== mask.byteLength) return false;
  for (let i = 0; i < ip.byteLength; i++) {
    if ((ip[i] & mask[i]) !== (addr[i] & mask[i])) return false;
  }
  return true;
}
