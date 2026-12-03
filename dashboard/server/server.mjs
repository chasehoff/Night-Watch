#!/usr/bin/env node
// Night Watch dashboard web server. Runs as the unprivileged nwdash user, reads what the collector writes,
// keeps its own files in DASH_DATA/web and never holds the push topic or any other collector secret.
import { createServer } from 'node:http';
import { readFile, readdir, mkdir } from 'node:fs/promises';
import { join, extname, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzip as gzipCb, gzipSync } from 'node:zlib';
import { promisify } from 'node:util';
import { createHash, randomBytes } from 'node:crypto';

import { loadDotEnv, dashPaths } from '../lib/config.mjs';
import { readJsonl, appendJsonl, pruneJsonl } from '../lib/jsonl.mjs';
import { emptySeries, RANGES } from '../lib/series.mjs';
import { DEFAULT_SETTINGS, ALERT_CATEGORIES, EMPTY_DECISIONS, keyId } from '../lib/findings.mjs';
import { JsonFile } from './store.mjs';
import { applyProbeReport, dediScanPlan, normMac } from './probe.mjs';
import { buildView } from './view.mjs';
import { Sessions, RateLimit, verifyPassword, hashPassword, parseCookies, sessionCookie, COOKIE, sha256, newToken, safeEqual } from './auth.mjs';
import { registrationOptions, assertionOptions, verifyRegistration, verifyAssertion, clientChallenge, Challenges } from './webauthn.mjs';
import { LiveHub } from './live.mjs';

const gzip = promisify(gzipCb);
const HERE = dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = resolve(HERE, '..', 'web');

export const DEVICE_ICONS = ['smartphone', 'tablet', 'laptop', 'monitor', 'tv', 'speaker', 'gamepad-2', 'printer', 'cctv', 'router', 'watch', 'lightbulb', 'plug', 'server', 'house', 'car', 'circle-help'];

class HttpError extends Error {
  constructor(status, message, extra = {}) {
    super(message);
    this.status = status;
    this.extra = extra;
  }
}

const str = (v, max = 100) => (typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, max) : '');
const ACCEPT_KEY = /^[a-z]+:[\w:.,\-/ ]{1,200}$/;
const HHMM = /^([01]\d|2[0-3]):[0-5]\d$/;

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.json': 'application/json',
  '.webmanifest': 'application/manifest+json',
  '.txt': 'text/plain; charset=utf-8',
};

export function securityHeaders({ https }) {
  return {
    'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    ...(https ? { 'Strict-Transport-Security': 'max-age=31536000' } : {}),
  };
}

/** Static files, read once (or on every request with DASH_DEV=1 so edits show up). */
async function loadStatic(root) {
  const files = new Map();
  async function walk(dir, prefix) {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch (e) {
      if (e.code === 'ENOENT') return;
      throw e;
    }
    for (const e of entries) {
      if (e.name.startsWith('.')) continue;
      const p = join(dir, e.name);
      if (e.isDirectory()) await walk(p, `${prefix}${e.name}/`);
      else if (TYPES[extname(e.name)]) {
        const body = await readFile(p);
        const type = TYPES[extname(e.name)];
        const text = /^(text|image\/svg|application)/.test(type);
        files.set(`/${prefix}${e.name}`, { body, gz: text && body.length > 1024 ? gzipSync(body) : null, type, etag: `"${createHash('sha256').update(body).digest('base64url').slice(0, 22)}"`, long: e.name.endsWith('.woff2') });
      }
    }
  }
  await walk(root, '');
  return files;
}

export async function createApp({ env = process.env, now = () => Date.now(), log = console } = {}) {
  const P = dashPaths(env);
  const port = Number(env.DASH_PORT || 8787);
  const origin = (env.DASH_ORIGIN || `http://localhost:${port}`).replace(/\/+$/, '');
  const originUrl = new URL(origin);
  const rpId = originUrl.hostname;
  const https = originUrl.protocol === 'https:';
  const trustProxy = new Set(String(env.DASH_TRUST_PROXY || '').split(',').map((s) => s.trim()).filter(Boolean));
  const dev = env.DASH_DEV === '1';
  const headers = securityHeaders({ https });
  await mkdir(P.web, { recursive: true, mode: 0o700 });

  const files = {
    snapshot: new JsonFile(P.snapshot, null),
    series: new JsonFile(P.series, emptySeries()),
    probe: new JsonFile(P.probe, null),
    probeSeries: new JsonFile(P.probeSeries, emptySeries()),
    devices: new JsonFile(P.devices, {}),
    decisions: new JsonFile(P.decisions, EMPTY_DECISIONS),
    settings: new JsonFile(P.settings, DEFAULT_SETTINGS),
    requests: new JsonFile(P.requests, {}),
    auth: new JsonFile(P.auth, { user: null, hash: null, passkeys: [] }),
  };
  const sessions = await new Sessions(P.sessions).load();
  const loginLimit = new RateLimit({ max: 5, windowMs: 15 * 60_000, globalMax: 40 });
  const probeLimit = new RateLimit({ max: 10, windowMs: 15 * 60_000, globalMax: 100 });
  const challenges = new Challenges();
  let staticFiles = await loadStatic(WEB_ROOT);
  let lastScanReq = 0;

  // The Live page: per-second samples and events, streamed over /api/live. DASH_LIVE=0 turns it off (tests).
  const live = new LiveHub({ paths: P, now, log, sessions, headers, readSnapshot: () => files.snapshot.get(), readProbe: () => files.probe.get() });
  if (env.DASH_LIVE !== '0') await live.start();

  const activity = (entries) => {
    const list = (Array.isArray(entries) ? entries : [entries]).map((e) => ({ area: 'Dashboard', ...e, t: e.t ?? now() }));
    live.activity(list);
    return appendJsonl(P.webActivity, list);
  };
  const device = (req) => {
    const ua = String(req.headers['user-agent'] ?? '');
    const os = /iPhone|iPad/.test(ua) ? 'iPhone' : /Android/.test(ua) ? 'Android' : /Windows/.test(ua) ? 'Windows' : /Mac OS X|Macintosh/.test(ua) ? 'Mac' : /Linux/.test(ua) ? 'Linux' : 'a browser';
    return os + ' · ' + clientIp(req);
  };

  function clientIp(req) {
    const peer = String(req.socket.remoteAddress ?? '').replace(/^::ffff:/, '');
    if (!trustProxy.has(peer)) return peer;
    const real = str(req.headers['x-real-ip'], 64);
    if (real) return real.replace(/^::ffff:/, '');
    const xff = String(req.headers['x-forwarded-for'] ?? '').split(',').map((s) => s.trim()).filter(Boolean);
    return (xff.at(-1) ?? peer).replace(/^::ffff:/, '');
  }

  async function readBody(req, limit) {
    const len = Number(req.headers['content-length'] ?? 0);
    if (len > limit) throw new HttpError(413, 'Request is too large.');
    const chunks = [];
    let size = 0;
    for await (const c of req) {
      size += c.length;
      if (size > limit) throw new HttpError(413, 'Request is too large.');
      chunks.push(c);
    }
    if (!size) return {};
    try {
      const v = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error();
      return v;
    } catch {
      throw new HttpError(400, 'Request body must be a JSON object.');
    }
  }

  async function send(req, res, status, body, extra = {}) {
    let buf = Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
    const h = { ...headers, 'Content-Type': typeof body === 'string' ? 'text/plain; charset=utf-8' : 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extra };
    if (buf.length > 2048 && /\bgzip\b/.test(req.headers['accept-encoding'] ?? '')) {
      buf = await gzip(buf);
      h['Content-Encoding'] = 'gzip';
      h.Vary = 'Accept-Encoding';
    }
    h['Content-Length'] = buf.length;
    res.writeHead(status, h);
    res.end(req.method === 'HEAD' ? undefined : buf);
  }

  function sessionOf(req) {
    const token = parseCookies(req.headers.cookie)[COOKIE];
    const s = sessions.get(token, now());
    return s ? { ...s, token } : null;
  }

  function requireSession(req) {
    const s = sessionOf(req);
    if (!s) throw new HttpError(401, 'Sign in again.', { signedOut: true });
    return s;
  }

  /** Cookie-authenticated POSTs must come from our own page: custom header (forces CORS preflight) + Origin. */
  function checkPostOrigin(req) {
    if (req.headers['x-nw'] !== '1') throw new HttpError(403, 'Missing request header.');
    const o = req.headers.origin;
    if (o && o !== origin) throw new HttpError(403, 'Wrong origin.');
    if (!o) {
      const ref = req.headers['sec-fetch-site'];
      if (ref && ref !== 'same-origin') throw new HttpError(403, 'Wrong origin.');
    }
  }

  async function startSession(res, req, how) {
    const token = await sessions.create({ ip: clientIp(req), ua: str(req.headers['user-agent'], 160), how }, now());
    return { 'Set-Cookie': sessionCookie(token, { secure: https }) };
  }

  function account(auth, session) {
    return {
      user: auth.user,
      passkeys: (auth.passkeys ?? []).map((k) => ({ id: k.id, name: k.name, created: k.created, lastUsed: k.lastUsed ?? null, transports: k.transports ?? [] })),
      probeTokenAt: auth.probeTokenHash ? auth.probeTokenAt ?? null : null,
      sessions: sessions.count(),
      sessionStarted: session?.created ?? null,
      passwordAt: auth.passwordAt ?? null,
    };
  }

  async function loadView(range, session) {
    const t = now();
    const [snap, series, probe, probeSeries, devices, decisions, settings, requests, auth, alertLog, webActivity] = await Promise.all([
      files.snapshot.get(),
      files.series.get(),
      files.probe.get(),
      files.probeSeries.get(),
      files.devices.get(),
      files.decisions.get(),
      files.settings.get(),
      files.requests.get(),
      files.auth.get(),
      readJsonl(P.alertLog, { since: t - 30 * 86_400_000, max: 60 }),
      readJsonl(P.webActivity, { since: t - 7 * 86_400_000, max: 80 }),
    ]);
    const view = buildView({ snap, series, probe, probeSeries, devices, decisions, settings, alertLog, webActivity, account: account(auth, session), range, now: t });
    view.requests = { scanAt: requests.scanAt ?? null, testPushAt: requests.testPushAt ?? null };
    return view;
  }

  // ---------------- decisions ----------------
  async function decide(body, session) {
    const op = str(body.do, 40);
    const t = now();
    const snap = await files.snapshot.get();
    const label = str(body.label, 120);
    let note = null;

    if (op === 'accept' || op === 'unaccept') {
      const key = str(body.key, 220);
      if (op === 'unaccept' && ['accounts', 'keys', 'devices'].includes(key)) {
        await files.decisions.update((d) => {
          if (key === 'accounts') Object.assign(d, { accounts: null, accountsAt: null });
          if (key === 'keys') Object.assign(d, { keys: null, keysAt: null });
          if (key === 'devices') d.devicesConfirmedAt = null;
        });
        note = { kind: 'plain', title: `Stopped trusting the confirmed ${key}`, detail: 'You will be asked to confirm them again' };
      } else {
        if (!ACCEPT_KEY.test(key)) throw new HttpError(400, 'That item cannot be marked.');
        await files.decisions.update((d) => {
          d.accepted ??= {};
          if (op === 'accept') d.accepted[key] = { t, label: label || key };
          else delete d.accepted[key];
        });
        note = op === 'accept' ? { kind: 'good', title: `Marked as expected: ${label || key}`, detail: 'Accepted on the dashboard' } : { kind: 'plain', title: `Watching again: ${label || key}`, detail: 'Undone on the dashboard' };
      }
    } else if (op === 'accept-ports') {
      const keys = (Array.isArray(body.keys) ? body.keys : []).slice(0, 100).map((k) => ({ key: str(k?.key ?? k, 220), label: str(k?.label, 120) })).filter((k) => /^port:(tcp|udp):\d{1,5}$/.test(k.key));
      if (!keys.length) throw new HttpError(400, 'Pick at least one port.');
      await files.decisions.update((d) => {
        d.accepted ??= {};
        for (const k of keys) d.accepted[k.key] = { t, label: k.label || k.key };
      });
      note = { kind: 'good', title: `Marked ${keys.length} port${keys.length === 1 ? '' : 's'} as expected`, detail: keys.map((k) => k.key.split(':').slice(1).join('/')).join(', ').slice(0, 200) };
    } else if (op === 'confirm-accounts') {
      const users = (snap?.security?.accounts ?? []).map((a) => a.user);
      if (!users.length) throw new HttpError(409, 'No account list from the dedi yet.');
      await files.decisions.update((d) => Object.assign(d, { accounts: users, accountsAt: t }));
      note = { kind: 'good', title: `Confirmed ${users.length} accounts on the dedi`, detail: users.join(', ').slice(0, 200) };
    } else if (op === 'confirm-account') {
      const user = str(body.value, 64);
      if (!(snap?.security?.accounts ?? []).some((a) => a.user === user)) throw new HttpError(404, 'That account is not on the dedi.');
      await files.decisions.update((d) => {
        d.accounts = [...new Set([...(d.accounts ?? []), user])];
        d.accountsAt = t;
      });
      note = { kind: 'good', title: `Confirmed account ${user}`, detail: 'Dedi' };
    } else if (op === 'confirm-keys' || op === 'confirm-key') {
      const all = (snap?.security?.accounts ?? []).flatMap((a) => a.keys.map((k) => keyId(a.user, k.fingerprint)));
      const want = op === 'confirm-key' ? [str(body.value, 200)] : Array.isArray(body.value) ? body.value.map((v) => str(v, 200)) : all;
      const ids = want.filter((id) => all.includes(id));
      if (!ids.length && op === 'confirm-key') throw new HttpError(404, 'That key is not on the dedi.');
      await files.decisions.update((d) => {
        d.keys = op === 'confirm-keys' ? ids : [...new Set([...(d.keys ?? []), ...ids])];
        d.keysAt = t;
      });
      note = { kind: 'good', title: op === 'confirm-key' ? 'Confirmed an SSH key' : `Confirmed ${ids.length} SSH keys`, detail: ids.map((id) => id.split(' ')[0]).filter((v, i, a) => a.indexOf(v) === i).join(', ') };
    } else if (op === 'confirm-devices') {
      const devices = await files.devices.get();
      await files.decisions.update((d) => Object.assign(d, { devicesConfirmedAt: t }));
      note = { kind: 'good', title: `Confirmed ${Object.keys(devices).length} home devices`, detail: 'New devices will alert you · Home', area: 'Home' };
    } else if (['name-device', 'not-mine', 'forget-device'].includes(op)) {
      const mac = normMac(body.mac);
      if (!mac) throw new HttpError(400, 'Bad device address.');
      const devs = await files.devices.get();
      if (!devs[mac]) throw new HttpError(404, 'That device is not in the list.');
      if (op === 'name-device') {
        const name = str(body.name, 40);
        if (!name) throw new HttpError(400, 'Give the device a name.');
        const icon = DEVICE_ICONS.includes(body.icon) ? body.icon : 'circle-help';
        await files.devices.update((d) => {
          Object.assign(d[mac], { name, icon, namedAt: t });
          delete d[mac].notMine;
        });
        await files.decisions.update((d) => {
          d.accepted ??= {};
          d.accepted[`dev:${mac}`] = { t, label: name };
        });
        note = { kind: 'good', title: `Named ${devs[mac].ip} “${name}”`, detail: 'Home', area: 'Home' };
      } else if (op === 'not-mine') {
        await files.devices.update((d) => {
          d[mac].notMine = true;
        });
        await files.decisions.update((d) => {
          if (d.accepted) delete d.accepted[`dev:${mac}`];
        });
        note = { kind: 'warn', title: `Marked ${devs[mac].ip} as not yours`, detail: 'Night Watch will flag it while it is online · Home', area: 'Home' };
      } else {
        await files.devices.update((d) => {
          delete d[mac];
        });
        await files.decisions.update((d) => {
          if (d.accepted) delete d.accepted[`dev:${mac}`];
        });
        note = { kind: 'plain', title: `Forgot device ${devs[mac].name ?? devs[mac].ip}`, detail: 'Home', area: 'Home' };
      }
    } else if (op === 'accept-dns') {
      const dns = (Array.isArray(body.value) ? body.value : []).map((v) => str(v, 64)).filter((v) => /^[0-9a-f.:%]+$/i.test(v)).sort();
      if (!dns.length) throw new HttpError(400, 'No DNS servers given.');
      await files.decisions.update((d) => Object.assign(d, { dnsBaseline: dns }));
      note = { kind: 'good', title: 'Accepted the new DNS servers', detail: `${dns.join(', ')} · Home`, area: 'Home' };
    } else if (op === 'accept-gateway') {
      const mac = normMac(body.value);
      if (!mac) throw new HttpError(400, 'Bad router address.');
      await files.decisions.update((d) => Object.assign(d, { gatewayMac: mac }));
      note = { kind: 'good', title: 'Accepted the new router', detail: `${mac.toUpperCase()} · Home`, area: 'Home' };
    } else if (op === 'assign-project') {
      // Clients page: which client a Coolify project belongs to. An empty client goes back to the automatic grouping.
      const project = str(body.project, 120);
      if (!(snap?.docker?.containers ?? []).some((c) => (c.project || c.name) === project)) throw new HttpError(404, 'That project is not on the dedi.');
      const client = str(body.client, 60).replace(/\s+/g, ' ');
      await files.decisions.update((d) => {
        d.clientAssign ??= {};
        if (client) d.clientAssign[project] = { client, t };
        else delete d.clientAssign[project];
      });
      note = client ? { kind: 'good', title: `Put ${project} under ${client}`, detail: 'Clients page', project, client } : { kind: 'plain', title: `${project} is grouped automatically again`, detail: 'Clients page', project };
    } else {
      throw new HttpError(400, 'Unknown action.');
    }
    if (note) await activity({ area: 'Dashboard', ...note, t });
    return { ok: true };
  }

  function cleanSettings(b) {
    const out = structuredClone(DEFAULT_SETTINGS);
    for (const k of ['crit', 'serious', 'warn']) if (typeof b?.push?.[k] === 'boolean') out.push[k] = b.push[k];
    for (const k of Object.keys(ALERT_CATEGORIES)) if (typeof b?.categories?.[k] === 'boolean') out.categories[k] = b.categories[k];
    if (typeof b?.quiet?.on === 'boolean') out.quiet.on = b.quiet.on;
    if (HHMM.test(b?.quiet?.from ?? '')) out.quiet.from = b.quiet.from;
    if (HHMM.test(b?.quiet?.to ?? '')) out.quiet.to = b.quiet.to;
    return out;
  }

  // ---------------- probe intake ----------------
  /** The home probe authenticates with its bearer token; bad tokens count against the sender's address. */
  async function checkProbeToken(req) {
    const ip = clientIp(req);
    const lim = probeLimit.check(ip, now());
    if (!lim.ok) throw new HttpError(429, 'Too many bad tokens.', { retryAfterS: lim.retryAfterS });
    const auth = await files.auth.get();
    const m = /^Bearer\s+(\S{20,200})$/.exec(req.headers.authorization ?? '');
    if (!auth.probeTokenHash || !m || !safeEqual(sha256(m[1]), auth.probeTokenHash)) {
      probeLimit.fail(ip, now());
      throw new HttpError(401, 'Bad probe token.');
    }
    return ip;
  }

  async function probeReport(req, res) {
    const ip = await checkProbeToken(req);
    const report = await readBody(req, 256 * 1024);
    const t = now();
    const [prevProbe, devices, decisions, snap, requests] = await Promise.all([files.probe.get(), files.devices.get(), files.decisions.get(), files.snapshot.get(), files.requests.get()]);
    let result;
    await files.probeSeries.update((series) => {
      result = applyProbeReport({ report, prevProbe, devices, decisions, series, publicIp: ip, now: t });
      return series;
    });
    await files.devices.set(result.devices);
    if (result.decisionsChanged) {
      await files.decisions.update((d) => {
        d.dnsBaseline ??= result.decisions.dnsBaseline;
        d.gatewayMac ??= result.decisions.gatewayMac;
      });
    }
    await files.probe.set(result.probe);
    if (result.activity.length) await activity(result.activity);
    live.probeCheckin({ report, result, now: t });
    const scan = dediScanPlan(snap, decisions, result.probe, requests, t);
    return send(req, res, 200, { ok: true, intervalSec: 60, scan });
  }

  // ---------------- routes ----------------
  const routes = {
    'GET /healthz': async (req, res) => send(req, res, 200, 'ok'),

    'GET /api/me': async (req, res) => {
      const s = sessionOf(req);
      const auth = await files.auth.get();
      if (!s) return send(req, res, 401, { signedIn: false, setup: !auth.hash, passkeys: (auth.passkeys ?? []).length > 0 });
      return send(req, res, 200, { signedIn: true, user: auth.user });
    },

    'GET /api/state': async (req, res, url) => {
      const s = requireSession(req);
      const range = RANGES[url.searchParams.get('range')] ? url.searchParams.get('range') : '24h';
      return send(req, res, 200, await loadView(range, s));
    },

    'POST /api/login': async (req, res) => {
      checkPostOrigin(req);
      const ip = clientIp(req);
      const lim = loginLimit.check(ip, now());
      if (!lim.ok) throw new HttpError(429, `Too many tries. Wait ${Math.ceil(lim.retryAfterS / 60)} min.`, { retryAfterS: lim.retryAfterS });
      const body = await readBody(req, 16 * 1024);
      const auth = await files.auth.get();
      if (!auth.hash) throw new HttpError(503, 'No password is set yet. Run set-password on the server.', { setup: true });
      const userOk = safeEqual(str(body.user, 64).toLowerCase(), String(auth.user ?? '').toLowerCase());
      const passOk = await verifyPassword(typeof body.password === 'string' ? body.password : '', auth.hash);
      if (!userOk || !passOk) {
        loginLimit.fail(ip, now());
        throw new HttpError(401, 'Wrong username or password.');
      }
      loginLimit.success(ip);
      const cookie = await startSession(res, req, 'password');
      live.add({ src: 'you', text: 'You signed in with your password', meta: device(req), quiet: true });
      return send(req, res, 200, { ok: true, user: auth.user }, cookie);
    },

    'POST /api/logout': async (req, res) => {
      checkPostOrigin(req);
      const s = sessionOf(req);
      if (s) {
        await sessions.revoke(s.token);
        live.add({ src: 'you', text: 'You signed out', meta: device(req), quiet: true });
      }
      return send(req, res, 200, { ok: true }, { 'Set-Cookie': sessionCookie('', { secure: https }) });
    },

    'POST /api/decide': async (req, res) => {
      checkPostOrigin(req);
      const s = requireSession(req);
      return send(req, res, 200, await decide(await readBody(req, 16 * 1024), s));
    },

    'POST /api/scan': async (req, res) => {
      checkPostOrigin(req);
      requireSession(req);
      const t = now();
      if (t - lastScanReq < 60_000) throw new HttpError(429, 'A scan was just requested. Give it a minute.');
      lastScanReq = t;
      await files.requests.update((r) => Object.assign(r, { scanAt: t }));
      return send(req, res, 200, { ok: true, at: t });
    },

    'POST /api/test-push': async (req, res) => {
      checkPostOrigin(req);
      requireSession(req);
      const snap = await files.snapshot.get();
      if (!snap?.push?.configured) throw new HttpError(409, 'Push is not set up on the dedi (NTFY_TOPIC).');
      const t = now();
      await files.requests.update((r) => Object.assign(r, { testPushAt: t }));
      return send(req, res, 200, { ok: true, at: t });
    },

    'POST /api/settings': async (req, res) => {
      checkPostOrigin(req);
      requireSession(req);
      const next = cleanSettings(await readBody(req, 16 * 1024));
      await files.settings.set(next);
      return send(req, res, 200, { ok: true, settings: next });
    },

    'POST /api/password': async (req, res) => {
      checkPostOrigin(req);
      const s = requireSession(req);
      const ip = clientIp(req);
      const lim = loginLimit.check(`pw:${ip}`, now());
      if (!lim.ok) throw new HttpError(429, 'Too many tries. Wait a while.');
      const body = await readBody(req, 16 * 1024);
      const auth = await files.auth.get();
      if (!(await verifyPassword(typeof body.current === 'string' ? body.current : '', auth.hash))) {
        loginLimit.fail(`pw:${ip}`, now());
        throw new HttpError(401, 'Your current password is not right.');
      }
      let hash;
      try {
        hash = await hashPassword(body.next);
      } catch (e) {
        throw new HttpError(400, e.message);
      }
      await files.auth.update((a) => Object.assign(a, { hash, passwordAt: now() }));
      await sessions.revokeAll(s.token);
      await activity({ kind: 'plain', title: 'Dashboard password changed', detail: 'Other sessions were signed out' });
      return send(req, res, 200, { ok: true });
    },

    'POST /api/sessions/revoke-all': async (req, res) => {
      checkPostOrigin(req);
      const s = requireSession(req);
      await sessions.revokeAll(s.token);
      await activity({ kind: 'plain', title: 'Signed out every other session', detail: 'Dashboard' });
      return send(req, res, 200, { ok: true });
    },

    'POST /api/probe-token': async (req, res) => {
      checkPostOrigin(req);
      requireSession(req);
      const token = `nwp_${newToken(32)}`;
      await files.auth.update((a) => Object.assign(a, { probeTokenHash: sha256(token), probeTokenAt: now() }));
      await activity({ kind: 'plain', title: 'New home-probe token made', detail: 'The old token stopped working' });
      return send(req, res, 200, { ok: true, token });
    },

    'POST /api/passkey/register/options': async (req, res) => {
      checkPostOrigin(req);
      const s = requireSession(req);
      const auth = await files.auth.get();
      if ((auth.passkeys ?? []).length >= 10) throw new HttpError(409, 'You already have 10 passkeys. Remove one first.');
      let userId = auth.userId;
      if (!userId) {
        userId = randomBytes(16).toString('base64url');
        await files.auth.update((a) => Object.assign(a, { userId: a.userId ?? userId }));
      }
      const challenge = challenges.issue('reg', { sid: s.id }, now());
      return send(req, res, 200, registrationOptions({ challenge, rpId, user: auth.user, userId, exclude: (auth.passkeys ?? []).map((k) => k.id) }));
    },

    'POST /api/passkey/register/verify': async (req, res) => {
      checkPostOrigin(req);
      const s = requireSession(req);
      const body = await readBody(req, 64 * 1024);
      const challenge = clientChallenge(body.credential);
      const ch = challenges.take(challenge, 'reg', now());
      if (!ch || ch.sid !== s.id) throw new HttpError(400, 'That passkey request expired. Try again.');
      let cred;
      try {
        cred = verifyRegistration(body.credential, { challenge, origin, rpId });
      } catch (e) {
        throw new HttpError(400, e.message);
      }
      const name = str(body.name, 40) || 'Passkey';
      await files.auth.update((a) => {
        a.passkeys = (a.passkeys ?? []).filter((k) => k.id !== cred.id);
        a.passkeys.push({ ...cred, name, created: now(), lastUsed: null });
      });
      await activity({ kind: 'good', title: `Passkey added: ${name}`, detail: 'Dashboard sign-in' });
      return send(req, res, 200, { ok: true });
    },

    'POST /api/passkey/delete': async (req, res) => {
      checkPostOrigin(req);
      requireSession(req);
      const body = await readBody(req, 16 * 1024);
      const id = str(body.id, 400);
      const auth = await files.auth.get();
      const k = (auth.passkeys ?? []).find((x) => x.id === id);
      if (!k) throw new HttpError(404, 'No such passkey.');
      await files.auth.update((a) => {
        a.passkeys = (a.passkeys ?? []).filter((x) => x.id !== id);
      });
      await activity({ kind: 'plain', title: `Passkey removed: ${k.name}`, detail: 'Dashboard sign-in' });
      return send(req, res, 200, { ok: true });
    },

    'POST /api/passkey/login/options': async (req, res) => {
      checkPostOrigin(req);
      const lim = loginLimit.check(clientIp(req), now());
      if (!lim.ok) throw new HttpError(429, `Too many tries. Wait ${Math.ceil(lim.retryAfterS / 60)} min.`);
      const auth = await files.auth.get();
      if (!(auth.passkeys ?? []).length) throw new HttpError(409, 'No passkeys yet. Sign in with your password, then add one in Settings.');
      return send(req, res, 200, assertionOptions({ challenge: challenges.issue('login', {}, now()), rpId }));
    },

    'POST /api/passkey/login/verify': async (req, res) => {
      checkPostOrigin(req);
      const ip = clientIp(req);
      const lim = loginLimit.check(ip, now());
      if (!lim.ok) throw new HttpError(429, `Too many tries. Wait ${Math.ceil(lim.retryAfterS / 60)} min.`);
      const body = await readBody(req, 64 * 1024);
      const challenge = clientChallenge(body.credential);
      const ch = challenges.take(challenge, 'login', now());
      const auth = await files.auth.get();
      const credential = (auth.passkeys ?? []).find((k) => k.id === str(body.credential?.id, 400));
      let signCount;
      try {
        if (!ch) throw new Error('That sign-in request expired. Try again.');
        if (!credential) throw new Error('This passkey is not registered here.');
        const handle = body.credential?.response?.userHandle;
        if (handle && auth.userId && handle !== auth.userId) throw new Error('This passkey belongs to another account.');
        ({ signCount } = verifyAssertion(body.credential, { challenge, origin, rpId, credential }));
      } catch (e) {
        loginLimit.fail(ip, now());
        throw new HttpError(401, e.message);
      }
      loginLimit.success(ip);
      await files.auth.update((a) => {
        const k = (a.passkeys ?? []).find((x) => x.id === credential.id);
        if (k) Object.assign(k, { signCount, lastUsed: now() });
      });
      const cookie = await startSession(res, req, 'passkey');
      live.add({ src: 'you', text: 'You signed in with a passkey', meta: device(req), quiet: true });
      return send(req, res, 200, { ok: true, user: auth.user }, cookie);
    },

    'POST /api/probe': probeReport,

    // Per-second ping samples and sweep progress from the home probe, every few seconds.
    'POST /api/probe/pulse': async (req, res) => {
      await checkProbeToken(req);
      live.probePulse(await readBody(req, 64 * 1024));
      return send(req, res, 200, { ok: true, pulseSec: live.watching() ? 5 : 30 });
    },

    // The Live page's stream (Server-Sent Events). It stays open; the hub writes to it every second.
    'GET /api/live': async (req, res) => {
      const s = requireSession(req);
      if (req.method === 'HEAD') return send(req, res, 200, '');
      if (!live.attach(req, res, s)) throw new HttpError(429, 'Too many live views are open. Close one and try again.');
    },
  };

  async function serveStatic(req, res, path) {
    if (dev) staticFiles = await loadStatic(WEB_ROOT);
    const f = staticFiles.get(path === '/' ? '/index.html' : path);
    if (!f) return send(req, res, 404, { error: 'Not found.' });
    const h = { ...headers, 'Content-Type': f.type, ETag: f.etag, 'Cache-Control': f.long ? 'public, max-age=31536000, immutable' : 'no-cache' };
    if (req.headers['if-none-match'] === f.etag) {
      res.writeHead(304, h);
      return res.end();
    }
    let body = f.body;
    if (f.gz && /\bgzip\b/.test(req.headers['accept-encoding'] ?? '')) {
      body = f.gz;
      h['Content-Encoding'] = 'gzip';
      h.Vary = 'Accept-Encoding';
    }
    h['Content-Length'] = body.length;
    res.writeHead(200, h);
    res.end(req.method === 'HEAD' ? undefined : body);
  }

  async function handle(req, res) {
    let url;
    try {
      url = new URL(req.url, 'http://x');
    } catch {
      return send(req, res, 400, { error: 'Bad URL.' });
    }
    const path = url.pathname;
    try {
      const method = req.method === 'HEAD' ? 'GET' : req.method;
      const route = routes[`${method} ${path}`];
      if (route) return await route(req, res, url);
      if (path.startsWith('/api/')) {
        const known = Object.keys(routes).some((k) => k.endsWith(` ${path}`));
        return send(req, res, known ? 405 : 404, { error: known ? 'Method not allowed.' : 'Not found.' });
      }
      if (method !== 'GET') return send(req, res, 405, { error: 'Method not allowed.' });
      if (path.includes('..') || path.includes('\\') || path.includes('\0')) return send(req, res, 400, { error: 'Bad path.' });
      return await serveStatic(req, res, path);
    } catch (e) {
      if (e instanceof HttpError) {
        const extra = e.extra?.retryAfterS ? { 'Retry-After': String(e.extra.retryAfterS) } : {};
        return send(req, res, e.status, { error: e.message, ...e.extra }, extra);
      }
      log.error(`[web] ${req.method} ${path}: ${e?.stack ?? e}`);
      if (!res.headersSent) return send(req, res, 500, { error: 'Something went wrong on the server.' });
      res.end();
    }
  }

  // Housekeeping: write session activity once a minute; trim the dashboard's own activity log daily.
  const timers = [
    setInterval(() => sessions.flush().catch((e) => log.error(`[web] sessions: ${e.message}`)), 60_000),
    setInterval(() => pruneJsonl(P.webActivity, 30 * 86_400_000).catch(() => {}), 6 * 3600_000),
  ];
  for (const t of timers) t.unref();

  return {
    handle,
    origin,
    rpId,
    paths: P,
    sessions,
    files,
    live,
    async close() {
      for (const t of timers) clearInterval(t);
      live.stop();
      await sessions.flush();
    },
  };
}

async function main() {
  if (process.env.DASH_DOTENV) loadDotEnv(process.env.DASH_DOTENV);
  process.umask(0o077);
  const app = await createApp();
  const bind = process.env.DASH_BIND || '10.0.1.1';
  const port = Number(process.env.DASH_PORT || 8787);
  const server = createServer({ requestTimeout: 20_000, headersTimeout: 10_000 }, (req, res) => app.handle(req, res));
  server.keepAliveTimeout = 5_000;
  server.listen(port, bind, () => console.log(`[web] Night Watch dashboard on http://${bind}:${port} for ${app.origin}`));
  const stop = async () => {
    server.close();
    await app.close();
    process.exit(0);
  };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) main().catch((e) => {
  console.error(`[web] ${e?.stack ?? e}`);
  process.exit(1);
});

export { HttpError, loadStatic, WEB_ROOT };
