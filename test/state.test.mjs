import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { step, markOnce, pruneNotified, readState, writeState } from '../src/state.mjs';

const FAIL = { ok: false, error: 'no response within 10 s' };
const OK = { ok: true };
const MIN = 60_000;

test('one failure does not open an incident', () => {
  const r = step(undefined, FAIL, 1000, 2);
  assert.equal(r.event, null);
  assert.equal(r.state.status, 'failing');
  assert.equal(r.state.fails, 1);
  assert.equal(r.state.firstFailAt, 1000);
});

test('second failure in a row opens an incident dated from the first failure', () => {
  const a = step(undefined, FAIL, 1000, 2);
  const b = step(a.state, FAIL, 1000 + 5 * MIN, 2);
  assert.equal(b.event.type, 'down');
  assert.equal(b.event.openedAt, 1000);
  assert.equal(b.state.status, 'down');
  assert.equal(b.state.incident.openedAt, 1000);
});

test('further failures while down produce no event', () => {
  let s = step(undefined, FAIL, 0, 2).state;
  s = step(s, FAIL, 5 * MIN, 2).state;
  const c = step(s, FAIL, 10 * MIN, 2);
  assert.equal(c.event, null);
  assert.equal(c.state.fails, 3);
  assert.equal(c.state.status, 'down');
});

test('first success after an incident reports recovery and duration', () => {
  let s = step(undefined, FAIL, 0, 2).state;
  s = step(s, FAIL, 5 * MIN, 2).state;
  const r = step(s, OK, 15 * MIN, 2);
  assert.equal(r.event.type, 'recovered');
  assert.equal(r.event.durationMs, 15 * MIN);
  assert.equal(r.event.error, FAIL.error);
  assert.equal(r.state.status, 'up');
  assert.equal(r.state.incident, null);
  assert.equal(r.state.fails, 0);
});

test('a blip that recovers before the threshold never alerts', () => {
  const a = step(undefined, FAIL, 0, 2);
  const b = step(a.state, OK, 5 * MIN, 2);
  assert.equal(a.event, null);
  assert.equal(b.event, null);
  assert.equal(b.state.status, 'up');
  assert.equal(b.state.firstFailAt, null);
});

test('flapping fail/ok/fail/ok never alerts with threshold 2', () => {
  let s;
  for (let i = 0; i < 6; i++) {
    const r = step(s, i % 2 === 0 ? FAIL : OK, i * 5 * MIN, 2);
    assert.equal(r.event, null);
    s = r.state;
  }
});

test('threshold 1 alerts on the first failure', () => {
  const r = step(undefined, FAIL, 0, 1);
  assert.equal(r.event.type, 'down');
});

test('success with no prior state is quiet', () => {
  const r = step(undefined, OK, 0, 2);
  assert.equal(r.event, null);
  assert.equal(r.state.status, 'up');
});

test('markOnce fires once per key per day', () => {
  const state = {};
  assert.equal(markOnce(state, 'cert:a.com', '2026-11-30'), true);
  assert.equal(markOnce(state, 'cert:a.com', '2026-11-30'), false);
  assert.equal(markOnce(state, 'cert:b.com', '2026-11-30'), true);
  assert.equal(markOnce(state, 'cert:a.com', '2026-12-01'), true);
});

test('pruneNotified drops markers older than a week', () => {
  const now = new Date('2026-11-30T12:00:00').getTime();
  const state = { notified: { old: '2026-11-01', recent: '2026-11-29' } };
  pruneNotified(state, now);
  assert.deepEqual(Object.keys(state.notified), ['recent']);
});

test('state round-trips and a corrupt file is set aside, not fatal', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'nw-state-'));
  const path = join(dir, 'state.json');

  const fresh = await readState(path);
  assert.deepEqual(fresh.sites, {});

  fresh.sites.x = { status: 'up' };
  await writeState(path, fresh);
  assert.equal((await readState(path)).sites.x.status, 'up');
  assert.match(await readFile(path, 'utf8'), /"status": "up"/);

  await writeFile(path, '{"sites": {');
  const recovered = await readState(path);
  assert.deepEqual(recovered.sites, {});
  const files = await readdir(dir);
  assert.ok(files.some((f) => f.startsWith('state.json.corrupt-')));
});
