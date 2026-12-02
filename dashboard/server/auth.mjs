// Password hashing, sessions, login rate limiting and cookies for the dashboard.
import { scrypt as scryptCb, randomBytes, timingSafeEqual, createHash } from 'node:crypto';
import { promisify } from 'node:util';
import { readJson, writeJson } from '../../src/state.mjs';

const scrypt = promisify(scryptCb);
const PARAMS = { N: 2 ** 15, r: 8, p: 1 };
const MAXMEM = 64 * 1024 * 1024;
export const MIN_PASSWORD = 12;

export const sha256 = (x) => createHash('sha256').update(x).digest('base64url');
export const newToken = (bytes = 32) => randomBytes(bytes).toString('base64url');

/** Constant-time comparison of two strings of any length. */
export function safeEqual(a, b) {
  const x = createHash('sha256').update(String(a ?? '')).digest();
  const y = createHash('sha256').update(String(b ?? '')).digest();
  return timingSafeEqual(x, y);
}

export async function hashPassword(password) {
  if (typeof password !== 'string' || [...password].length < MIN_PASSWORD) throw new Error(`Use at least ${MIN_PASSWORD} characters.`);
  if (password.length > 1024) throw new Error('That password is too long.');
  const salt = randomBytes(16);
  const key = await scrypt(password.normalize('NFKC'), salt, 32, { ...PARAMS, maxmem: MAXMEM });
  return `scrypt$${PARAMS.N}$${PARAMS.r}$${PARAMS.p}$${salt.toString('base64url')}$${key.toString('base64url')}`;
}

// Used when there is no stored hash, so a wrong username takes as long as a wrong password.
const DUMMY = 'scrypt$32768$8$1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

export async function verifyPassword(password, stored) {
  const parts = String(stored || DUMMY).split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt' || typeof password !== 'string' || password.length > 1024) return false;
  const [, N, r, p, salt, hash] = parts;
  const want = Buffer.from(hash, 'base64url');
  if (want.length < 16) return false;
  const got = await scrypt(password.normalize('NFKC'), Buffer.from(salt, 'base64url'), want.length, { N: Number(N), r: Number(r), p: Number(p), maxmem: MAXMEM });
  return timingSafeEqual(got, want) && Boolean(stored);
}

const SESSION_MS = 30 * 86_400_000;

/** Sessions keyed by the sha256 of the cookie token, so the file never holds a usable token. */
export class Sessions {
  constructor(path, { ttlMs = SESSION_MS } = {}) {
    this.path = path;
    this.ttl = ttlMs;
    this.map = {};
    this.dirty = false;
  }
  async load() {
    this.map = await readJson(this.path, {});
    this.prune();
    return this;
  }
  prune(now = Date.now()) {
    for (const [k, s] of Object.entries(this.map)) {
      if (now - s.lastSeen > this.ttl) {
        delete this.map[k];
        this.dirty = true;
      }
    }
  }
  async create(meta = {}, now = Date.now()) {
    const token = newToken();
    this.map[sha256(token)] = { created: now, lastSeen: now, ...meta };
    await this.save();
    return token;
  }
  /** The session for a cookie token, sliding its expiry forward. */
  get(token, now = Date.now()) {
    if (!token || typeof token !== 'string' || token.length > 200) return null;
    const id = sha256(token);
    const s = this.map[id];
    if (!s) return null;
    if (now - s.lastSeen > this.ttl) {
      delete this.map[id];
      this.dirty = true;
      return null;
    }
    if (now - s.lastSeen > 5 * 60_000) {
      s.lastSeen = now;
      this.dirty = true;
    }
    return { id, ...s };
  }
  /** Whether the session with this id (from get) is still valid. Unlike get, an open stream does not keep it alive. */
  peek(id, now = Date.now()) {
    const s = this.map[id];
    return Boolean(s && now - s.lastSeen <= this.ttl);
  }
  async revoke(token) {
    if (!token) return;
    delete this.map[sha256(token)];
    await this.save();
  }
  async revokeAll(exceptToken = null) {
    const keep = exceptToken ? sha256(exceptToken) : null;
    for (const k of Object.keys(this.map)) if (k !== keep) delete this.map[k];
    await this.save();
  }
  count() {
    return Object.keys(this.map).length;
  }
  list() {
    return Object.entries(this.map).map(([id, s]) => ({ id, ...s }));
  }
  async save() {
    this.dirty = false;
    await writeJson(this.path, this.map);
  }
  async flush() {
    if (this.dirty) await this.save();
  }
}

/** Failed-attempt limiter: `max` failures per key per window, plus a global ceiling. */
export class RateLimit {
  constructor({ max = 5, windowMs = 15 * 60_000, globalMax = 40 } = {}) {
    this.max = max;
    this.windowMs = windowMs;
    this.globalMax = globalMax;
    this.fails = new Map();
    this.all = [];
  }
  #recent(list, now) {
    return list.filter((t) => now - t < this.windowMs);
  }
  check(key, now = Date.now()) {
    const mine = this.#recent(this.fails.get(key) ?? [], now);
    this.all = this.#recent(this.all, now);
    const blockedBy = mine.length >= this.max ? mine : this.all.length >= this.globalMax ? this.all : null;
    if (!blockedBy) return { ok: true };
    return { ok: false, retryAfterS: Math.ceil((this.windowMs - (now - blockedBy[0])) / 1000) };
  }
  fail(key, now = Date.now()) {
    this.fails.set(key, [...this.#recent(this.fails.get(key) ?? [], now), now]);
    this.all.push(now);
    if (this.fails.size > 5000) this.fails.clear();
  }
  success(key) {
    this.fails.delete(key);
  }
}

export function parseCookies(header = '') {
  const out = {};
  for (const part of String(header).split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    if (k) out[k] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

export const COOKIE = 'nw_session';

export function sessionCookie(token, { secure = true, maxAgeS = SESSION_MS / 1000 } = {}) {
  return [`${COOKIE}=${token}`, 'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${token ? maxAgeS : 0}`, secure ? 'Secure' : null].filter(Boolean).join('; ');
}
