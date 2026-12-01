import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readdir, writeFile, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { appendHistory, readHistory, appendEvents, readEvents, siteStats, percentile, pruneHistory } from '../src/history.mjs';
import { localDay } from '../src/util.mjs';

const DAY = 86_400_000;

test('percentile uses nearest rank', () => {
  const xs = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000];
  assert.equal(percentile(xs, 50), 500);
  assert.equal(percentile(xs, 95), 1000);
  assert.equal(percentile([42], 95), 42);
  assert.equal(percentile([], 50), null);
});

test('siteStats counts uptime by checks and latency over successes only', () => {
  const recs = [
    { ok: true, ms: 200 },
    { ok: true, ms: 400 },
    { ok: false, ms: 10_000 },
    { ok: true, ms: 300 },
  ];
  const s = siteStats(recs);
  assert.equal(s.checks, 4);
  assert.equal(s.failed, 1);
  assert.equal(s.uptimePct, 75);
  assert.equal(s.p50Ms, 300);
  assert.equal(s.maxMs, 400);
  assert.equal(siteStats([]).uptimePct, null);
});

test('history round-trips across day files and filters by time', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'nw-hist-'));
  const now = Date.now();
  await appendHistory(dir, [{ t: now - DAY, s: 'a', ok: true, ms: 100 }], now - DAY);
  await appendHistory(dir, [{ t: now - 60_000, s: 'a', ok: false, ms: 9000, e: 'x' }, { t: now - 60_000, s: 'b', ok: true, ms: 50 }], now - 60_000);

  const all = await readHistory(dir, now - 2 * DAY, now);
  assert.equal(all.length, 3);
  const recent = await readHistory(dir, now - 3_600_000, now);
  assert.equal(recent.length, 2);
  assert.ok(recent.every((r) => r.t >= now - 3_600_000));
});

test('a half-written last line is skipped', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'nw-hist-'));
  const now = Date.now();
  await mkdir(join(dir, 'history'), { recursive: true });
  await writeFile(join(dir, 'history', `${localDay(now)}.jsonl`), `${JSON.stringify({ t: now, s: 'a', ok: true, ms: 1 })}\n{"t":`);
  assert.equal((await readHistory(dir, now - 1000, now + 1000)).length, 1);
});

test('events round-trip', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'nw-ev-'));
  await appendEvents(dir, [{ t: 1000, type: 'down', siteId: 'a' }, { t: 5000, type: 'recovered', siteId: 'a' }]);
  assert.equal((await readEvents(dir, 0, 10_000)).length, 2);
  assert.equal((await readEvents(dir, 2000, 10_000)).length, 1);
  assert.deepEqual(await readEvents(join(dir, 'missing'), 0), []);
});

test('pruneHistory removes only files older than the cutoff', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'nw-prune-'));
  const now = Date.now();
  await mkdir(join(dir, 'history'), { recursive: true });
  for (const age of [0, 10, 89, 91, 200]) {
    await writeFile(join(dir, 'history', `${localDay(now - age * DAY)}.jsonl`), '');
  }
  await writeFile(join(dir, 'history', 'notes.txt'), 'keep me');
  const removed = await pruneHistory(dir, 90, now);
  assert.equal(removed, 2);
  const left = await readdir(join(dir, 'history'));
  assert.equal(left.length, 4);
  assert.ok(left.includes('notes.txt'));
});
