import { test } from 'node:test';
import assert from 'node:assert/strict';
import { notify, truncate } from '../src/notify.mjs';
import { pingHeartbeat } from '../src/heartbeat.mjs';

const quiet = { log() {}, error() {} };
const MSG = { title: 'a.example is down', message: 'connection refused', priority: 4, tags: ['rotating_light'], click: 'https://a.example/' };

function fakeFetch(responses) {
  const calls = [];
  const fn = async (url, init) => {
    calls.push({ url, init });
    const next = responses.shift();
    if (next instanceof Error) throw next;
    return { ok: next < 400, status: next, text: async () => 'err' };
  };
  fn.calls = calls;
  return fn;
}

test('publishes JSON to the ntfy server root with topic and token', async () => {
  const f = fakeFetch([200]);
  const r = await notify(MSG, { env: { NTFY_SERVER: 'https://ntfy.example/', NTFY_TOPIC: 'nw-secret', NTFY_TOKEN: 'tk' }, fetchImpl: f, log: quiet });
  assert.equal(r.sent, true);
  assert.equal(f.calls[0].url, 'https://ntfy.example/');
  assert.equal(f.calls[0].init.headers.authorization, 'Bearer tk');
  const body = JSON.parse(f.calls[0].init.body);
  assert.deepEqual(body, { topic: 'nw-secret', title: MSG.title, message: MSG.message, priority: 4, tags: ['rotating_light'], click: MSG.click });
});

test('defaults to ntfy.sh and sends no auth header without a token', async () => {
  const f = fakeFetch([200]);
  await notify(MSG, { env: { NTFY_TOPIC: 't' }, fetchImpl: f, log: quiet });
  assert.equal(f.calls[0].url, 'https://ntfy.sh/');
  assert.equal(f.calls[0].init.headers.authorization, undefined);
});

test('retries once, then gives up without throwing', async () => {
  const f = fakeFetch([502, Object.assign(new Error('x'), { code: 'ECONNRESET' })]);
  const r = await notify(MSG, { env: { NTFY_TOPIC: 't' }, fetchImpl: f, log: quiet, retryDelayMs: 0 });
  assert.equal(r.sent, false);
  assert.equal(f.calls.length, 2);
  assert.equal(r.error, 'ECONNRESET');

  const g = fakeFetch([500, 200]);
  assert.equal((await notify(MSG, { env: { NTFY_TOPIC: 't' }, fetchImpl: g, log: quiet, retryDelayMs: 0 })).sent, true);
});

test('dry-run and a missing topic print instead of sending', async () => {
  const lines = [];
  const log = { log: (s) => lines.push(s), error() {} };
  const f = fakeFetch([]);
  await notify(MSG, { dryRun: true, env: { NTFY_TOPIC: 't' }, fetchImpl: f, log });
  await notify(MSG, { env: {}, fetchImpl: f, log });
  assert.equal(f.calls.length, 0);
  assert.match(lines[0], /^\[dry-run\] push \(priority 4\): a\.example is down/);
  assert.match(lines[1], /NTFY_TOPIC not set/);
});

test('long messages are cut below the ntfy limit on a character boundary', () => {
  const long = 'é'.repeat(5000);
  const cut = truncate(long);
  assert.ok(Buffer.byteLength(cut) <= 3800);
  assert.match(cut, /truncated\)$/);
  assert.ok(!cut.includes('�'));
  assert.equal(truncate('short'), 'short');
});

test('heartbeat pings /fail on failure and nothing without a URL', async () => {
  const f = fakeFetch([200, 200]);
  await pingHeartbeat('ok', { url: 'https://hc.example/abc', fetchImpl: f, log: quiet });
  await pingHeartbeat('fail', { url: 'https://hc.example/abc/', fetchImpl: f, log: quiet });
  await pingHeartbeat('ok', { url: undefined, fetchImpl: f, log: quiet });
  assert.deepEqual(f.calls.map((c) => c.url), ['https://hc.example/abc', 'https://hc.example/abc/fail']);
});
