// Dashboard web server end to end: a real HTTP server over a temporary data folder.
// Tests run in order and share one server, the way a browser session would.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { gunzipSync } from 'node:zlib';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createApp } from '../dashboard/server/server.mjs';
import { hashPassword, sha256 } from '../dashboard/server/auth.mjs';
import { makeAuthenticator } from './helpers/webauthn-fake.mjs';

const ORIGIN = 'https://nw.test';
const RP = 'nw.test';
const PASS = 'a long test password';
const NEW_PASS = 'another long test password';
const ROUTER = 'a4:2b:b0:11:22:33';
const PHONE = '5e:11:22:33:44:55';

let dir, app, server, port;
const errors = [];
const S = {}; // cookies and tokens shared between steps

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'nw-dash-'));
  mkdirSync(join(dir, 'web'), { recursive: true });
  writeFileSync(join(dir, 'web', 'auth.json'), JSON.stringify({ user: 'owner', hash: await hashPassword(PASS), passkeys: [] }));
  app = await createApp({ env: { DASH_DATA: dir, DASH_ORIGIN: ORIGIN }, log: { error: (m) => errors.push(m) } });
  server = http.createServer((req, res) => app.handle(req, res));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
});

after(async () => {
  await new Promise((r) => server.close(r));
  await app.close();
  rmSync(dir, { recursive: true, force: true });
});

const read = (...p) => JSON.parse(readFileSync(join(dir, ...p), 'utf8'));
const readLines = (...p) => readFileSync(join(dir, ...p), 'utf8').trim().split('\n').map((l) => JSON.parse(l));

function call(method, path, { body, cookie, headers = {}, nw = true, origin = ORIGIN } = {}) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? null : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
    const h = {
      ...(method === 'POST' && nw ? { 'X-NW': '1' } : {}),
      ...(method === 'POST' && origin ? { Origin: origin } : {}),
      ...(cookie ? { Cookie: `nw_session=${cookie}` } : {}),
      ...(data ? { 'Content-Type': 'application/json', 'Content-Length': data.length } : {}),
      ...headers,
    };
    const req = http.request({ host: '127.0.0.1', port, method, path, headers: h }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const raw = Buffer.concat(chunks);
        const text = (res.headers['content-encoding'] === 'gzip' ? gunzipSync(raw) : raw).toString('utf8');
        let json = null;
        try {
          json = JSON.parse(text);
        } catch {}
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}
const post = (path, body, opts = {}) => call('POST', path, { body, ...opts });
const cookieOf = (r) => /nw_session=([^;]*)/.exec([].concat(r.headers['set-cookie'] ?? []).join('\n'))?.[1] ?? null;

const login = async (password = PASS) => {
  const r = await post('/api/login', { user: 'owner', password });
  assert.equal(r.status, 200, r.text);
  return cookieOf(r);
};

// ---------------------------------------------------------------- public routes

test('health check, static page and security headers', async () => {
  const h = await call('GET', '/healthz');
  assert.equal(h.status, 200);
  assert.equal(h.text, 'ok');

  const page = await call('GET', '/');
  assert.equal(page.status, 200);
  assert.match(page.headers['content-type'], /text\/html/);
  assert.match(page.headers['content-security-policy'], /default-src 'none'/);
  assert.match(page.headers['content-security-policy'], /frame-ancestors 'none'/);
  assert.equal(page.headers['x-frame-options'], 'DENY');
  assert.equal(page.headers['strict-transport-security'], 'max-age=31536000');
  const cached = await call('GET', '/', { headers: { 'If-None-Match': page.headers.etag } });
  assert.equal(cached.status, 304);

  assert.equal((await call('GET', '/api/nope')).status, 404);
  assert.equal((await call('GET', '/api/login')).status, 405);
  assert.equal((await call('GET', '/..%2f..%2fetc%2fpasswd')).status, 400);
  assert.equal((await call('GET', '/nothing-here.js')).status, 404);
});

test('signed out: me says so, state refuses', async () => {
  const me = await call('GET', '/api/me');
  assert.equal(me.status, 401);
  assert.deepEqual(me.json, { signedIn: false, setup: false, passkeys: false });
  const st = await call('GET', '/api/state');
  assert.equal(st.status, 401);
  assert.equal(st.json.signedOut, true);
});

// ---------------------------------------------------------------- password sign-in

test('login refuses cross-site requests before looking at the password', async () => {
  const body = { user: 'owner', password: PASS };
  assert.equal((await post('/api/login', body, { nw: false })).status, 403);
  assert.equal((await post('/api/login', body, { origin: 'https://evil.test' })).status, 403);
  assert.equal((await post('/api/login', body, { origin: null, headers: { 'Sec-Fetch-Site': 'cross-site' } })).status, 403);
  assert.equal((await post('/api/login', '[1,2]')).status, 400);
  assert.equal((await post('/api/login', 'x'.repeat(20_000))).status, 413);
});

test('login: wrong user or password is 401, the right one sets a strict cookie', async () => {
  assert.equal((await post('/api/login', { user: 'owner', password: 'not the password' })).status, 401);
  assert.equal((await post('/api/login', { user: 'someone', password: PASS })).status, 401);
  const r = await post('/api/login', { user: 'OWNER', password: PASS });
  assert.equal(r.status, 200);
  const sc = [].concat(r.headers['set-cookie']).join('');
  assert.match(sc, /HttpOnly/);
  assert.match(sc, /SameSite=Strict/);
  assert.match(sc, /Secure/);
  S.main = cookieOf(r);
  assert.ok(S.main.length >= 40);
  const me = await call('GET', '/api/me', { cookie: S.main });
  assert.deepEqual(me.json, { signedIn: true, user: 'owner' });
  assert.ok(!readFileSync(join(dir, 'web', 'sessions.json'), 'utf8').includes(S.main));
});

test('state builds a view before the dedi or the probe has reported', async () => {
  const r = await call('GET', '/api/state?range=7d', { cookie: S.main, headers: { 'Accept-Encoding': 'gzip' } });
  assert.equal(r.status, 200);
  assert.equal(r.headers['content-encoding'], 'gzip'); // the view is large; the helper unzips it
  assert.equal(r.json.range, '7d');
  assert.ok(Array.isArray(r.json.findings));
  assert.deepEqual(r.json.requests, { scanAt: null, testPushAt: null });
  assert.equal(r.json.account.user, 'owner');
  const bad = await call('GET', '/api/state?range=forever', { cookie: S.main });
  assert.equal(bad.json.range, '24h');
});

// ---------------------------------------------------------------- settings and decisions

test('settings keep only known, valid values', async () => {
  const r = await post('/api/settings', { push: { warn: false, crit: 'yes' }, categories: { devices: false, bogus: false }, quiet: { on: true, from: '22:30', to: '25:00' } }, { cookie: S.main });
  assert.equal(r.status, 200);
  const s = read('web', 'settings.json');
  assert.deepEqual(s.push, { crit: true, serious: true, warn: false });
  assert.equal(s.categories.devices, false);
  assert.equal(s.categories.bogus, undefined);
  assert.deepEqual(s.quiet, { on: true, from: '22:30', to: '07:00' });
  assert.equal((await post('/api/settings', {}, { cookie: null })).status, 401);
});

test('decide: accept and undo, with bad input refused', async () => {
  const ok = await post('/api/decide', { do: 'accept', key: 'port:tcp:8000', label: 'Coolify' }, { cookie: S.main });
  assert.equal(ok.status, 200);
  assert.deepEqual(Object.keys(read('web', 'decisions.json').accepted), ['port:tcp:8000']);
  assert.equal(readLines('web', 'activity.jsonl').at(-1).title, 'Marked as expected: Coolify');

  assert.equal((await post('/api/decide', { do: 'accept', key: 'BAD KEY!' }, { cookie: S.main })).status, 400);
  assert.equal((await post('/api/decide', { do: 'launch-missiles' }, { cookie: S.main })).status, 400);
  assert.equal((await post('/api/decide', { do: 'confirm-accounts' }, { cookie: S.main })).status, 409);
  assert.equal((await post('/api/decide', { do: 'name-device', mac: 'nope', name: 'x' }, { cookie: S.main })).status, 400);
  assert.equal((await post('/api/decide', { do: 'name-device', mac: PHONE, name: 'x' }, { cookie: S.main })).status, 404);
  assert.equal((await post('/api/decide', { do: 'accept', key: 'port:tcp:8000' }, { cookie: S.main, nw: false })).status, 403);

  await post('/api/decide', { do: 'unaccept', key: 'port:tcp:8000' }, { cookie: S.main });
  assert.deepEqual(read('web', 'decisions.json').accepted, {});
});

test('scan requests are spaced out, test push needs push set up', async () => {
  const a = await post('/api/scan', {}, { cookie: S.main });
  assert.equal(a.status, 200);
  assert.equal(read('web', 'requests.json').scanAt, a.json.at);
  assert.equal((await post('/api/scan', {}, { cookie: S.main })).status, 429);
  assert.equal((await post('/api/test-push', {}, { cookie: S.main })).status, 409);
});

// ---------------------------------------------------------------- home probe

const report = (devices) => ({
  version: '1.0.0',
  host: 'desk',
  os: 'Windows',
  intervalSec: 60,
  self: { ip: '192.168.1.20', mac: '3c:22:fb:00:11:22' },
  net: { localIp: '192.168.1.20', gateway: '192.168.1.1', netmask: '255.255.255.0', cidr: '192.168.1.0/24', dns: ['192.168.1.1'], iface: 'Wi-Fi' },
  latency: { target: '1.1.1.1', ms: 11, loss: 0 },
  gateway: { ms: 2, loss: 0 },
  ...(devices ? { sweep: { devices } } : {}),
});
const probePost = (token, body) => post('/api/probe', body, { nw: false, origin: null, headers: token ? { Authorization: `Bearer ${token}` } : {} });

test('probe: no token yet means 401; a new token is shown once and stored hashed', async () => {
  assert.equal((await probePost(null, report())).status, 401);
  const r = await post('/api/probe-token', {}, { cookie: S.main });
  assert.equal(r.status, 200);
  assert.match(r.json.token, /^nwp_[\w-]{43}$/);
  S.probe = r.json.token;
  const auth = read('web', 'auth.json');
  assert.equal(auth.probeTokenHash, sha256(S.probe));
  assert.ok(!JSON.stringify(auth).includes(S.probe));
});

test('probe: reports fill devices and baselines; the dedi scan plan follows the snapshot', async () => {
  const first = await probePost(S.probe, report([{ ip: '192.168.1.1', mac: ROUTER }, { ip: '192.168.1.40', mac: PHONE, hostname: 'Pixel' }]));
  assert.equal(first.status, 200, first.text);
  assert.deepEqual(first.json, { ok: true, intervalSec: 60, scan: null });
  const devices = read('web', 'devices.json');
  assert.deepEqual(Object.keys(devices).sort(), [PHONE, ROUTER].sort());
  const decisions = read('web', 'decisions.json');
  assert.equal(decisions.gatewayMac, ROUTER);
  assert.deepEqual(decisions.dnsBaseline, ['192.168.1.1']);
  assert.equal(read('web', 'probe.json').host, 'desk');
  assert.equal(readLines('web', 'activity.jsonl').at(-1).title, 'Home probe found 2 devices');

  // the collector writes a snapshot; the next report gets told what to scan from outside
  writeFileSync(
    join(dir, 'snapshot.json'),
    JSON.stringify({
      v: 1,
      t: Date.now(),
      system: { info: { ip: '203.0.113.10', disks: [] }, sample: { cpu: 3, mem: 30 } },
      docker: { containers: [{ id: 'c1', name: 'coolify', label: 'coolify', state: 'h', restartCount: 0, ports: [{ ip: '0.0.0.0', port: 8000, proto: 'tcp' }] }] },
      security: {
        firewall: { installed: true, active: true, defaultIncoming: 'deny', allow: ['22/tcp'] },
        listening: [{ proto: 'tcp', addr: '0.0.0.0', port: 22, proc: 'sshd' }, { proto: 'tcp', addr: '0.0.0.0', port: 8000, proc: 'docker-proxy' }],
      },
      push: { configured: true },
    }),
  );
  const second = await probePost(S.probe, report());
  assert.deepEqual(second.json.scan, { host: '203.0.113.10', ports: [22, 8000], due: true });

  const st = await call('GET', '/api/state', { cookie: S.main });
  assert.equal(st.status, 200, st.text);
  assert.ok(st.json.findings.some((f) => f.key === 'ports:bypass'));
  assert.ok(st.json.findings.some((f) => f.key === 'devices:confirm'));
  assert.equal((await post('/api/test-push', {}, { cookie: S.main })).status, 200);
});

test('decide: assign a project to a client on the Clients page, and back to automatic', async () => {
  const before = await call('GET', '/api/state', { cookie: S.main });
  assert.deepEqual(before.json.clients.list.map((c) => [c.name, c.kind]), [['Coolify', 'infra']]);

  const ok = await post('/api/decide', { do: 'assign-project', project: 'coolify', client: '  Acme   Corp ' }, { cookie: S.main });
  assert.equal(ok.status, 200, ok.text);
  assert.equal(read('web', 'decisions.json').clientAssign.coolify.client, 'Acme Corp');
  assert.equal(readLines('web', 'activity.jsonl').at(-1).title, 'Put coolify under Acme Corp');
  const after = await call('GET', '/api/state', { cookie: S.main });
  assert.deepEqual(after.json.clients.list.map((c) => [c.name, c.projects[0].how]), [['Acme Corp', 'you']]);

  assert.equal((await post('/api/decide', { do: 'assign-project', project: 'nope', client: 'X' }, { cookie: S.main })).status, 404);
  await post('/api/decide', { do: 'assign-project', project: 'coolify', client: '' }, { cookie: S.main });
  assert.deepEqual(read('web', 'decisions.json').clientAssign, {});
});

test('probe: naming and confirming devices', async () => {
  const named = await post('/api/decide', { do: 'name-device', mac: PHONE.toUpperCase(), name: 'Phone', icon: 'smartphone' }, { cookie: S.main });
  assert.equal(named.status, 200, named.text);
  assert.equal(read('web', 'devices.json')[PHONE].name, 'Phone');
  assert.ok(read('web', 'decisions.json').accepted[`dev:${PHONE}`]);
  assert.equal((await post('/api/decide', { do: 'confirm-devices' }, { cookie: S.main })).status, 200);
  assert.ok(read('web', 'decisions.json').devicesConfirmedAt);
  const st = await call('GET', '/api/state', { cookie: S.main });
  assert.ok(!st.json.findings.some((f) => f.key === 'devices:confirm'));
});

test('probe: a replaced token stops working', async () => {
  const old = S.probe;
  S.probe = (await post('/api/probe-token', {}, { cookie: S.main })).json.token;
  assert.equal((await probePost(old, report())).status, 401);
  assert.equal((await probePost(S.probe, report())).status, 200);
});

// ---------------------------------------------------------------- passkeys

test('passkey: register from a signed-in session', async () => {
  const opts = await post('/api/passkey/register/options', {}, { cookie: S.main });
  assert.equal(opts.status, 200);
  assert.equal(opts.json.rp.id, RP);
  assert.equal(opts.json.user.name, 'owner');
  S.userId = opts.json.user.id;
  S.key = makeAuthenticator('ES256', { userHandle: S.userId });
  const credential = S.key.register({ challenge: opts.json.challenge, origin: ORIGIN, rpId: RP });
  const r = await post('/api/passkey/register/verify', { credential, name: 'Test key' }, { cookie: S.main });
  assert.equal(r.status, 200, r.text);
  // the challenge is used up
  assert.equal((await post('/api/passkey/register/verify', { credential, name: 'Again' }, { cookie: S.main })).status, 400);
  const pk = read('web', 'auth.json').passkeys;
  assert.equal(pk.length, 1);
  assert.equal(pk[0].name, 'Test key');
  assert.equal((await call('GET', '/api/me')).json.passkeys, true);
});

test('passkey: sign in, no replays, no other account', async () => {
  const opts = await post('/api/passkey/login/options', {});
  assert.equal(opts.status, 200);
  assert.equal(opts.json.rpId, RP);
  const credential = S.key.assert({ challenge: opts.json.challenge, origin: ORIGIN, rpId: RP, counter: 1 });
  const r = await post('/api/passkey/login/verify', { credential });
  assert.equal(r.status, 200, r.text);
  S.passkeySession = cookieOf(r);
  assert.equal((await call('GET', '/api/me', { cookie: S.passkeySession })).json.signedIn, true);
  assert.equal(read('web', 'auth.json').passkeys[0].signCount, 1);

  assert.equal((await post('/api/passkey/login/verify', { credential })).status, 401, 'replay');

  const o2 = await post('/api/passkey/login/options', {});
  const wrongUser = S.key.assert({ challenge: o2.json.challenge, origin: ORIGIN, rpId: RP, counter: 2, handle: 'someone-else' });
  const w = await post('/api/passkey/login/verify', { credential: wrongUser });
  assert.equal(w.status, 401);
  assert.match(w.json.error, /another account/);
});

// ---------------------------------------------------------------- password change, sessions, sign-out

test('changing the password signs out every other session', async () => {
  assert.equal((await post('/api/password', { current: 'wrong password!', next: NEW_PASS }, { cookie: S.main })).status, 401);
  assert.equal((await post('/api/password', { current: PASS, next: 'short' }, { cookie: S.main })).status, 400);
  assert.equal((await post('/api/password', { current: PASS, next: NEW_PASS }, { cookie: S.main })).status, 200);
  assert.equal((await call('GET', '/api/me', { cookie: S.passkeySession })).status, 401);
  assert.equal((await call('GET', '/api/me', { cookie: S.main })).status, 200);
  assert.equal((await post('/api/login', { user: 'owner', password: PASS })).status, 401);
  S.other = await login(NEW_PASS);
});

test('sign out everywhere else, remove a passkey, then sign out', async () => {
  assert.equal((await post('/api/sessions/revoke-all', {}, { cookie: S.main })).status, 200);
  assert.equal((await call('GET', '/api/me', { cookie: S.other })).status, 401);

  const id = read('web', 'auth.json').passkeys[0].id;
  assert.equal((await post('/api/passkey/delete', { id }, { cookie: S.main })).status, 200);
  assert.equal((await post('/api/passkey/delete', { id }, { cookie: S.main })).status, 404);
  assert.equal((await post('/api/passkey/login/options', {})).status, 409);

  const out = await post('/api/logout', {}, { cookie: S.main });
  assert.equal(out.status, 200);
  assert.match([].concat(out.headers['set-cookie']).join(''), /Max-Age=0/);
  assert.equal((await call('GET', '/api/me', { cookie: S.main })).status, 401);
});

test('probe: repeated bad tokens get rate limited', async () => {
  let r;
  for (let i = 0; i < 12; i++) {
    r = await probePost('nwp_' + 'x'.repeat(43), report());
    if (r.status === 429) break;
    assert.equal(r.status, 401);
  }
  assert.equal(r.status, 429);
  assert.ok(Number(r.headers['retry-after']) > 0);
  // even the right token waits it out
  assert.equal((await probePost(S.probe, report())).status, 429);
});

test('the server logged no unexpected errors', () => {
  assert.deepEqual(errors, []);
});
