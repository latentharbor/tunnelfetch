// RFC 6265 / 6265bis DOM-free cookie jar with domain indexing and injectable clock.

const MONTHS = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];
const MAX_COOKIE_BYTES = 4096;
const MAX_EXPIRY_MS = 8.64e15;

/**
 * Parse a cookie date per RFC 6265 s5.1.1, rejecting nonexistent calendar dates (e.g. Feb 30).
 * @param {string} s
 * @returns {number | null} epoch milliseconds UTC, or null
 */
export function parseCookieDate(s) {
  const tokens = s.split(/[\x09\x20-\x2f\x3b-\x40\x5b-\x60\x7b-\x7e]+/).filter((t) => t !== '');
  let time = null;
  let day = null;
  let month = null;
  let year = null;
  for (const tok of tokens) {
    if (time === null) {
      const m = /^(\d{1,2}):(\d{1,2}):(\d{1,2})(?:\D.*)?$/.exec(tok);
      if (m) {
        time = [Number(m[1]), Number(m[2]), Number(m[3])];
        continue;
      }
    }
    if (day === null) {
      const m = /^(\d{1,2})(?:\D.*)?$/.exec(tok);
      if (m) {
        day = Number(m[1]);
        continue;
      }
    }
    if (month === null) {
      const idx = MONTHS.indexOf(tok.slice(0, 3).toLowerCase());
      if (idx >= 0) {
        month = idx;
        continue;
      }
    }
    if (year === null) {
      const m = /^(\d{2,4})(?:\D.*)?$/.exec(tok);
      if (m) {
        year = Number(m[1]);
        continue;
      }
    }
  }
  if (time === null || day === null || month === null || year === null) return null;
  if (year >= 70 && year <= 99) year += 1900;
  else if (year >= 0 && year <= 69) year += 2000;
  const [hh, mm, ss] = time;
  if (day < 1 || day > 31 || year < 1601 || hh > 23 || mm > 59 || ss > 59) return null;
  const ms = Date.UTC(year, month, day, hh, mm, ss);
  const check = new Date(ms);
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month ||
    check.getUTCDate() !== day
  ) {
    return null;
  }
  return ms;
}

/**
 * RFC 6265 s5.1.4 default path.
 * @param {string} requestPath
 * @returns {string}
 */
export function defaultPath(requestPath) {
  if (!requestPath || requestPath[0] !== '/') return '/';
  const cut = requestPath.lastIndexOf('/');
  return cut === 0 ? '/' : requestPath.slice(0, cut);
}

/**
 * RFC 6265 s5.1.4 path-match.
 * @param {string} requestPath
 * @param {string} cookiePath
 * @returns {boolean}
 */
export function pathMatches(requestPath, cookiePath) {
  if (requestPath === cookiePath) return true;
  if (!requestPath.startsWith(cookiePath)) return false;
  return cookiePath.endsWith('/') || requestPath[cookiePath.length] === '/';
}

/**
 * RFC 6265 s5.1.3 domain-match: exact or host ends with '.' + domain.
 * @param {string} host
 * @param {string} cookieDomain
 * @returns {boolean}
 */
export function domainMatches(host, cookieDomain) {
  if (host === cookieDomain) return true;
  return host.endsWith('.' + cookieDomain);
}

const looksLikeIp = (host) =>
  /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':') || /^\[.*\]$/.test(host);

let seqCounter = 0;

/**
 * A stored cookie record (live jar state).
 * @typedef {object} Cookie
 * @property {string} name
 * @property {string} value
 * @property {string} domain
 * @property {boolean} hostOnly
 * @property {string} path
 * @property {boolean} secure
 * @property {boolean} httpOnly
 * @property {string | null} sameSite
 * @property {number} expiry epoch ms, or Infinity for session cookies
 * @property {number} creation epoch ms from the injected clock
 * @property {number} seq creation-order tiebreak
 */

/**
 * @typedef {object} CookieJarOptions
 * @property {() => number} [now] injectable clock returning epoch ms
 * @property {number} [maxCookies] global cap, default 3000
 * @property {number} [maxPerDomain] per-domain cap, default 50
 */

export class CookieJar {
  /**
   * @param {CookieJarOptions} [options]
   */
  constructor({ now = () => Date.now(), maxCookies = 3000, maxPerDomain = 50 } = {}) {
    /** @private */
    this._now = now;
    /** @private */
    this._maxCookies = maxCookies;
    /** @private */
    this._maxPerDomain = maxPerDomain;
    /** @private @type {Map<string, { count: number, byPath: Map<string, Map<string, Cookie>> }>} */
    this._byDomain = new Map();
    /** @private */
    this._size = 0;
    /** @private */
    this._rejected = 0;
  }

  /** Count of Set-Cookie values ignored per RFC rules. */
  get rejected() {
    return this._rejected;
  }

  get size() {
    return this._size;
  }

  /** @private */
  _get(domain, path, name) {
    return this._byDomain.get(domain)?.byPath.get(path)?.get(name);
  }

  /** @private @param {Cookie} cookie */
  _put(cookie) {
    let bucket = this._byDomain.get(cookie.domain);
    if (!bucket) {
      bucket = { count: 0, byPath: new Map() };
      this._byDomain.set(cookie.domain, bucket);
    }
    let byName = bucket.byPath.get(cookie.path);
    if (!byName) {
      byName = new Map();
      bucket.byPath.set(cookie.path, byName);
    }
    if (!byName.has(cookie.name)) {
      bucket.count++;
      this._size++;
    }
    byName.set(cookie.name, cookie);
  }

  /** @private */
  _delete(domain, path, name) {
    const bucket = this._byDomain.get(domain);
    if (!bucket) return false;
    const byName = bucket.byPath.get(path);
    if (!byName || !byName.delete(name)) return false;
    if (byName.size === 0) bucket.byPath.delete(path);
    bucket.count--;
    this._size--;
    if (bucket.count === 0) this._byDomain.delete(domain);
    return true;
  }

  /**
   * Ingest Set-Cookie values from one response. Rejections are silent and counted in `rejected`.
   * @param {string | URL} url
   * @param {string[]} setCookieValues
   * @returns {void}
   */
  setFromResponse(url, setCookieValues) {
    const u = url instanceof URL ? url : new URL(url);
    const host = u.hostname.toLowerCase();
    const secure = u.protocol === 'https:';
    for (const value of setCookieValues) {
      if (!this._setOne(host, secure, u.pathname, value)) this._rejected++;
    }
  }

  /**
   * @private
   * @param {string} host
   * @param {boolean} requestSecure
   * @param {string} requestPath
   * @param {string} setCookie
   * @returns {boolean}
   */
  _setOne(host, requestSecure, requestPath, setCookie) {
    if (typeof setCookie !== 'string') return false;
    const semi = setCookie.indexOf(';');
    const pair = semi === -1 ? setCookie : setCookie.slice(0, semi);
    const eq = pair.indexOf('=');
    if (eq === -1) return false;
    const name = pair.slice(0, eq).trim();
    let value = pair.slice(eq + 1).trim();
    if (name === '') return false;
    if (/[\x00-\x1f\x7f]/.test(name) || /[\x00-\x1f\x7f]/.test(value)) return false;
    if (/[\s;,]/.test(name)) return false;
    if (value.length >= 2 && value[0] === '"' && value.at(-1) === '"') value = value.slice(1, -1);
    if (name.length + value.length > MAX_COOKIE_BYTES) return false;

    let maxAge = null;
    let expires = null;
    let domainAttr = null;
    let pathAttr = null;
    let secure = false;
    let httpOnly = false;
    let sameSite = null;
    if (semi !== -1) {
      for (const rawAttr of setCookie.slice(semi + 1).split(';')) {
        const aeq = rawAttr.indexOf('=');
        const aname = (aeq === -1 ? rawAttr : rawAttr.slice(0, aeq)).trim().toLowerCase();
        const avalue = aeq === -1 ? '' : rawAttr.slice(aeq + 1).trim();
        switch (aname) {
          case 'expires': {
            const t = parseCookieDate(avalue);
            if (t !== null) expires = t;
            break;
          }
          case 'max-age': {
            if (/^-?\d+$/.test(avalue)) maxAge = Number(avalue);
            break;
          }
          case 'domain': {
            if (avalue !== '') domainAttr = avalue.replace(/^\./, '').toLowerCase();
            break;
          }
          case 'path': {
            pathAttr = avalue;
            break;
          }
          case 'secure':
            secure = true;
            break;
          case 'httponly':
            httpOnly = true;
            break;
          case 'samesite':
            sameSite = avalue.toLowerCase();
            break;
          default:
            break;
        }
      }
    }

    if (secure && !requestSecure) return false;

    // RFC 6265bis s5.4 / s5.7 cookie name prefixes (ASCII case-insensitive).
    if (/^__secure-/i.test(name)) {
      if (!secure) return false;
    } else if (/^__host-/i.test(name)) {
      if (!secure || domainAttr !== null || pathAttr !== '/') return false;
    }

    let domain = host;
    let hostOnly = true;
    if (domainAttr !== null) {
      if (!domainAttr.includes('.')) {
        if (domainAttr !== host) return false;
      } else if (looksLikeIp(host)) {
        if (domainAttr !== host) return false;
      } else {
        if (!domainMatches(host, domainAttr)) return false;
        domain = domainAttr;
        hostOnly = false;
      }
    }

    const path = pathAttr && pathAttr[0] === '/' ? pathAttr : defaultPath(requestPath);

    const now = this._now();
    let expiry = Infinity;
    if (maxAge !== null) {
      if (maxAge <= 0) {
        expiry = -Infinity;
      } else {
        const delta = maxAge * 1000;
        expiry = Number.isFinite(delta) && now + delta <= MAX_EXPIRY_MS ? now + delta : MAX_EXPIRY_MS;
      }
    } else if (expires !== null) {
      expiry = expires;
    }

    let existing = this._get(domain, path, name);
    if (existing && existing.expiry <= now) {
      this._delete(domain, path, name);
      existing = undefined;
    }

    // Leave Secure Cookies Alone (RFC 6265bis s5.7): an insecure origin cannot overwrite,
    // delete, or shadow an existing live Secure cookie.
    if (!requestSecure) {
      if (existing?.secure) return false;
      if (this._hasMatchingSecureCookie(host, domain, path, name, now)) return false;
    }

    if (expiry <= now) {
      this._delete(domain, path, name);
      return true;
    }

    /** @type {Cookie} */
    const record = {
      name,
      value,
      domain,
      hostOnly,
      path,
      secure,
      httpOnly,
      sameSite,
      expiry,
      creation: existing ? existing.creation : now,
      seq: existing ? existing.seq : seqCounter++,
    };
    this._put(record);
    this._enforceCaps(domain, now);
    return true;
  }

  /**
   * Check whether a non-secure Set-Cookie would collide with or shadow a live Secure cookie.
   * @private
   */
  _hasMatchingSecureCookie(host, domain, path, name, now) {
    const ip = looksLikeIp(host);
    let d = host;
    for (;;) {
      const bucket = this._byDomain.get(d);
      if (bucket) {
        for (const [cPath, byName] of bucket.byPath) {
          const c = byName.get(name);
          if (!c || !c.secure) continue;
          if (c.expiry <= now) {
            this._delete(d, cPath, name);
            continue;
          }
          const domainOverlap =
            c.hostOnly
              ? c.domain === host && (d === domain || domainMatches(c.domain, domain))
              : domainMatches(host, c.domain) &&
                (domainMatches(domain, c.domain) || domainMatches(c.domain, domain));
          if (domainOverlap && (pathMatches(path, cPath) || pathMatches(cPath, path))) {
            return true;
          }
        }
      }
      if (ip) break;
      const dot = d.indexOf('.');
      if (dot === -1) break;
      d = d.slice(dot + 1);
    }
    return false;
  }

  /**
   * Purge expired cookies inside one domain bucket.
   * @private
   */
  _purgeExpiredInBucket(domain, bucket, now) {
    for (const [path, byName] of bucket.byPath) {
      for (const [name, c] of byName) {
        if (c.expiry <= now) this._delete(domain, path, name);
      }
    }
  }

  /**
   * Enforce per-domain and global caps only when exceeded, purging expired cookies first.
   * @private
   * @param {string} domain
   * @param {number} now
   */
  _enforceCaps(domain, now) {
    const bucket = this._byDomain.get(domain);
    if ((!bucket || bucket.count <= this._maxPerDomain) && this._size <= this._maxCookies) {
      return;
    }

    if (bucket && bucket.count > this._maxPerDomain) {
      this._purgeExpiredInBucket(domain, bucket, now);
      const current = this._byDomain.get(domain);
      if (current && current.count > this._maxPerDomain) {
        const inDomain = [];
        for (const byName of current.byPath.values()) {
          for (const c of byName.values()) inDomain.push(c);
        }
        inDomain.sort((a, b) => a.creation - b.creation || a.seq - b.seq);
        const drop = inDomain.length - this._maxPerDomain;
        for (let i = 0; i < drop; i++) {
          const c = inDomain[i];
          this._delete(c.domain, c.path, c.name);
        }
      }
    }

    if (this._size > this._maxCookies) {
      for (const [d, b] of [...this._byDomain]) this._purgeExpiredInBucket(d, b, now);
      if (this._size > this._maxCookies) {
        const all = this.entries();
        all.sort((a, b) => a.creation - b.creation || a.seq - b.seq);
        const drop = all.length - this._maxCookies;
        for (let i = 0; i < drop; i++) {
          const c = all[i];
          this._delete(c.domain, c.path, c.name);
        }
      }
    }
  }

  /**
   * Build the Cookie header value for a request URL, or null when no cookie matches.
   * Walks only matching domain suffixes (`O(labels)`).
   * @param {string | URL} url
   * @returns {string | null}
   */
  headerFor(url) {
    const u = url instanceof URL ? url : new URL(url);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    const host = u.hostname.toLowerCase();
    const requestPath = u.pathname || '/';
    const secureChannel = u.protocol === 'https:';
    const now = this._now();
    const ip = looksLikeIp(host);
    /** @type {Cookie[]} */
    const matched = [];

    let d = host;
    let isExact = true;
    for (;;) {
      const bucket = this._byDomain.get(d);
      if (bucket) {
        for (const [path, byName] of bucket.byPath) {
          if (!pathMatches(requestPath, path)) continue;
          for (const [name, c] of byName) {
            if (c.expiry <= now) {
              this._delete(d, path, name);
              continue;
            }
            if (!isExact && c.hostOnly) continue;
            if (c.secure && !secureChannel) continue;
            matched.push(c);
          }
        }
      }
      if (ip) break;
      const dot = d.indexOf('.');
      if (dot === -1) break;
      d = d.slice(dot + 1);
      isExact = false;
    }

    if (matched.length === 0) return null;
    matched.sort(
      (a, b) => b.path.length - a.path.length || a.creation - b.creation || a.seq - b.seq,
    );
    return matched.map((c) => `${c.name}=${c.value}`).join('; ');
  }

  /**
   * All stored cookies (live records; do not mutate).
   * @returns {Cookie[]}
   */
  entries() {
    /** @type {Cookie[]} */
    const out = [];
    for (const bucket of this._byDomain.values()) {
      for (const byName of bucket.byPath.values()) {
        for (const c of byName.values()) out.push(c);
      }
    }
    return out;
  }
}
