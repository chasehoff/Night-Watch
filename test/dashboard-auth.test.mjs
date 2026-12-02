// Dashboard: passwords, sessions, rate limits, cookies and passkeys (with real generated keys).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { hashPassword, verifyPassword, Sessions, RateLimit, parseCookies, sessionCookie, safeEqual, sha256 } from '../dashboard/server/auth.mjs';
import { decodeCbor, parseAuthData, coseToJwk, clientChallenge, registrationOptions, verifyRegistration, verifyAssertion, Challenges } from '../dashboard/server/webauthn.mjs';
import { encodeCbor, makeAuthenticator } from './helpers/webauthn-fake.mjs';

const MIN = 60_000;
const DAY = 86_400_000;

// ---------------------------------------------------------------- passwords

test('hashPassword refuses short passwords and verifyPassword checks the hash', async () => {
  await assert.rejects(hashPassword('short'), /at least 12/);
  await assert.rejects(hashPassword(42), /at least 12/);
  const h = await hashPassword('correct horse battery');
  assert.match(h, /^scrypt\$32768\$8\$1\$[\w-]+\$[\w-]+$/);
  assert.equal(await verifyPassword('correct horse battery', h), true);
  assert.equal(await verifyPassword('correct horse batterY', h), false);
  assert.equal(await verifyPassword('correct horse battery', null), false); // no password set yet
  assert.equal(await verifyPassword('correct horse battery', 'md5$abc'), false);
  assert.equal(await verifyPassword(undefined, h), false);
  // NFKC: the same password typed with a compatibility character still matches
  const h2 = await hashPassword('ﬁve fine words!');
  assert.equal(await verifyPassword('five fine words!', h2), true);
});

test('safeEqual compares any two strings', () => {
  assert.equal(safeEqual('abc', 'abc'), true);
  assert.equal(safeEqual('abc', 'abcd'), false);
  assert.equal(safeEqual(undefined, ''), true);
});

// ---------------------------------------------------------------- sessions

test('Sessions store only token hashes, slide forward and expire', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'nw-sess-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'sessions.json');
  const s = await new Sessions(file, { ttlMs: DAY }).load();
  const t0 = Date.now();
  const token = await s.create({ ip: '198.51.100.2', how: 'password' }, t0);
  const onDisk = readFileSync(file, 'utf8');
  assert.ok(!onDisk.includes(token), 'the raw token never hits the disk');
  assert.ok(onDisk.includes(sha256(token)));

  assert.equal(s.get(token, t0 + MIN).ip, '198.51.100.2');
  assert.equal(s.get('nope', t0), null);
  assert.equal(s.get('x'.repeat(300), t0), null);
  // sliding: used 20 hours later, still valid 20 hours after that
  assert.ok(s.get(token, t0 + 20 * 3600_000));
  assert.ok(s.get(token, t0 + 40 * 3600_000));
  assert.equal(s.get(token, t0 + 70 * 3600_000), null);
  assert.equal(s.count(), 0);
});

test('Sessions.revokeAll keeps the current one and survives a reload', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'nw-sess-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'sessions.json');
  const s = await new Sessions(file).load();
  const a = await s.create();
  const b = await s.create();
  const c = await s.create();
  await s.revoke(c);
  assert.equal(s.count(), 2);
  await s.revokeAll(a);
  const again = await new Sessions(file).load();
  assert.ok(again.get(a));
  assert.equal(again.get(b), null);
});

// ---------------------------------------------------------------- rate limit and cookies

test('RateLimit blocks after max failures per key, and globally', () => {
  const rl = new RateLimit({ max: 3, windowMs: 10 * MIN, globalMax: 5 });
  const t0 = 1_000_000;
  for (let i = 0; i < 3; i++) rl.fail('a', t0 + i);
  const blocked = rl.check('a', t0 + MIN);
  assert.equal(blocked.ok, false);
  assert.equal(blocked.retryAfterS, 540);
  assert.equal(rl.check('b', t0 + MIN).ok, true);
  rl.fail('b', t0 + MIN);
  rl.fail('c', t0 + MIN);
  assert.equal(rl.check('d', t0 + MIN).ok, false, 'global ceiling');
  assert.equal(rl.check('a', t0 + 11 * MIN).ok, true, 'window passed');
  rl.success('a');
  assert.equal(rl.fails.has('a'), false);
});

test('parseCookies and sessionCookie', () => {
  assert.deepEqual(parseCookies('a=1; nw_session=abc%3D; junk; =x'), { a: '1', nw_session: 'abc=' });
  assert.deepEqual(parseCookies(undefined), {});
  const c = sessionCookie('tok');
  assert.match(c, /^nw_session=tok; Path=\/; HttpOnly; SameSite=Strict; Max-Age=2592000; Secure$/);
  assert.match(sessionCookie('', { secure: false }), /Max-Age=0$/);
});

// ---------------------------------------------------------------- CBOR and authenticator data

test('decodeCbor reads what WebAuthn uses and refuses what it does not', () => {
  const m = new Map([[1, 2], [3, -7], [-1, 1], ['s', 'text'], ['b', Buffer.from([1, 2, 3])], ['a', [0, 23, 24, 255, 256, 65536, 2 ** 32]], ['t', true], ['n', null]]);
  const { value, end } = decodeCbor(encodeCbor(m));
  assert.equal(end, encodeCbor(m).length);
  assert.equal(value.get(3), -7);
  assert.equal(value.get(-1), 1);
  assert.equal(value.get('s'), 'text');
  assert.deepEqual([...value.get('b')], [1, 2, 3]);
  assert.deepEqual(value.get('a'), [0, 23, 24, 255, 256, 65536, 2 ** 32]);
  assert.equal(value.get('t'), true);
  assert.equal(value.get('n'), null);
  assert.equal(decodeCbor(Buffer.from([0xf9, 0x3c, 0x00])).value, 1); // half float 1.0
  assert.equal(decodeCbor(Buffer.from([0xc2, 0x41, 0x05])).value[0], 5); // a tag is skipped
  assert.throws(() => decodeCbor(Buffer.from([0x5f])), /indefinite/);
  assert.throws(() => decodeCbor(Buffer.from([0x43, 1])), /unexpected end/);
  assert.throws(() => decodeCbor(Buffer.from([0x9a, 0, 1, 0, 0])), /too long/);
  let deep = Buffer.from([0]);
  for (let i = 0; i < 20; i++) deep = Buffer.concat([Buffer.from([0x81]), deep]);
  assert.throws(() => decodeCbor(deep), /nested too deeply/);
});

test('parseAuthData reads flags, counter and the attested credential', () => {
  const auth = makeAuthenticator('ES256');
  const ad = auth.authData('nw.test', { flags: 0x45, counter: 7, attested: true });
  const a = parseAuthData(ad);
  assert.equal(a.up, true);
  assert.equal(a.uv, true);
  assert.equal(a.signCount, 7);
  assert.deepEqual(a.credId, auth.credId);
  assert.equal(coseToJwk(a.cose).alg, -7);
  assert.throws(() => parseAuthData(Buffer.alloc(10)), /too short/);
  assert.throws(() => coseToJwk(new Map([[1, 2], [3, -35]])), /Unsupported/);
});

// ---------------------------------------------------------------- registration and sign-in ceremonies

const RP = 'nw.test';
const ORIGIN = 'https://nw.test';

for (const kind of ['ES256', 'Ed25519', 'RS256']) {
  test(`passkey register then sign in (${kind})`, () => {
    const auth = makeAuthenticator(kind);
    const challenge = randomBytes(32).toString('base64url');
    const reg = auth.register({ challenge, origin: ORIGIN, rpId: RP });
    assert.equal(clientChallenge(reg), challenge);
    const cred = verifyRegistration(reg, { challenge, origin: ORIGIN, rpId: RP });
    assert.equal(cred.id, auth.credId.toString('base64url'));
    assert.equal(cred.alg, auth.alg);
    assert.equal(cred.signCount, 0);
    assert.deepEqual(cred.transports, ['internal']);

    const c2 = randomBytes(32).toString('base64url');
    const login = auth.assert({ challenge: c2, origin: ORIGIN, rpId: RP, counter: 1 });
    assert.deepEqual(verifyAssertion(login, { challenge: c2, origin: ORIGIN, rpId: RP, credential: cred }), { signCount: 1 });
  });
}

test('verifyRegistration rejects the wrong challenge, origin, site and missing verification', () => {
  const auth = makeAuthenticator('ES256');
  const challenge = 'abc';
  const ok = { challenge, origin: ORIGIN, rpId: RP };
  assert.throws(() => verifyRegistration(auth.register(ok), { ...ok, challenge: 'other' }), /challenge/);
  assert.throws(() => verifyRegistration(auth.register({ ...ok, origin: 'https://evil.test' }), ok), /Origin/);
  assert.throws(() => verifyRegistration(auth.register({ ...ok, rpId: 'evil.test' }), ok), /another site/);
  assert.throws(() => verifyRegistration(auth.register({ ...ok, flags: 0x41 }), ok), /did not verify you/);
  assert.throws(() => verifyRegistration(auth.register({ ...ok, flags: 0x44 }), ok), /presence/);
  assert.throws(() => verifyRegistration(auth.register({ ...ok, type: 'webauthn.get' }), ok), /ceremony/);
  assert.throws(() => verifyRegistration(auth.register({ ...ok, crossOrigin: true }), ok), /Cross-origin/);
  assert.throws(() => verifyRegistration({ ...auth.register(ok), id: 'different' }, ok), /mismatch/);
  assert.throws(() => verifyRegistration({ ...auth.register(ok), type: 'password' }, ok), /public-key/);
});

test('verifyAssertion rejects a bad signature, another key and a counter that went backwards', () => {
  const auth = makeAuthenticator('ES256');
  const cred = verifyRegistration(auth.register({ challenge: 'r', origin: ORIGIN, rpId: RP }), { challenge: 'r', origin: ORIGIN, rpId: RP });
  const ok = { challenge: 'c', origin: ORIGIN, rpId: RP };

  const tampered = auth.assert({ ...ok, counter: 5 });
  const sig = Buffer.from(tampered.response.signature, 'base64url');
  sig[sig.length - 1] ^= 1;
  tampered.response.signature = sig.toString('base64url');
  assert.throws(() => verifyAssertion(tampered, { ...ok, credential: { ...cred, signCount: 0 } }), /signature/);

  const other = makeAuthenticator('ES256');
  assert.throws(() => verifyAssertion(other.assert({ ...ok, counter: 5 }), { ...ok, credential: cred }), /signature/);

  assert.throws(() => verifyAssertion(auth.assert({ ...ok, counter: 5 }), { ...ok, credential: { ...cred, signCount: 5 } }), /counter/);
  assert.throws(() => verifyAssertion(auth.assert({ ...ok, counter: 5 }), { ...ok, challenge: 'stale', credential: cred }), /challenge/);
  assert.throws(() => verifyAssertion(auth.assert({ ...ok, counter: 5 }), { ...ok, credential: null }), /Unknown passkey/);
  // authenticators that never count (both zero) are fine
  assert.deepEqual(verifyAssertion(auth.assert({ ...ok, counter: 0 }), { ...ok, credential: { ...cred, signCount: 0 } }), { signCount: 0 });
});

test('registrationOptions asks for a discoverable, verified passkey', () => {
  const o = registrationOptions({ challenge: 'c', rpId: RP, user: 'owner', userId: 'u1', exclude: ['k1'] });
  assert.equal(o.rp.id, RP);
  assert.equal(o.authenticatorSelection.residentKey, 'required');
  assert.equal(o.authenticatorSelection.userVerification, 'required');
  assert.deepEqual(o.pubKeyCredParams.map((p) => p.alg), [-7, -8, -257]);
  assert.deepEqual(o.excludeCredentials, [{ type: 'public-key', id: 'k1' }]);
});

test('Challenges are single use, kind-checked and expire', () => {
  const ch = new Challenges(MIN);
  const t0 = 1_000_000;
  const a = ch.issue('reg', { sid: 's1' }, t0);
  assert.equal(ch.take(a, 'login', t0), null, 'wrong kind (and now used up)');
  assert.equal(ch.take(a, 'reg', t0), null);
  const b = ch.issue('reg', { sid: 's1' }, t0);
  assert.equal(ch.take(b, 'reg', t0 + 1000).sid, 's1');
  assert.equal(ch.take(b, 'reg', t0 + 1000), null);
  const c = ch.issue('login', {}, t0);
  assert.equal(ch.take(c, 'login', t0 + 2 * MIN), null);
  assert.equal(ch.take(42, 'login', t0), null);
});

