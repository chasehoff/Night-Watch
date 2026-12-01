import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { normalizeConfig, ROOT } from '../src/context.mjs';
import { join } from 'node:path';

test('both shipped configs are valid', async () => {
  for (const name of ['sites.json', 'sites.example.json']) {
    const raw = JSON.parse(await readFile(join(ROOT, name), 'utf8'));
    const { sites } = normalizeConfig(raw);
    assert.ok(sites.length > 0, name);
  }
});

test('pages may be plain strings; defaults are filled in', () => {
  const { defaults, sites } = normalizeConfig({
    defaults: { timeoutMs: 5000 },
    clients: [{ name: 'Acme', sites: [{ id: 'acme', pages: ['https://app.acme.example/'] }] }],
  });
  assert.equal(defaults.timeoutMs, 5000);
  assert.equal(defaults.failThreshold, 2);
  const [s] = sites;
  assert.deepEqual(s.pages, [{ url: 'https://app.acme.example/' }]);
  assert.equal(s.name, 'app.acme.example');
  assert.equal(s.client, 'Acme');
  assert.equal(s.domain, 'acme.example');
  assert.equal(s.paused, false);
});

test('websocket defaults to expecting 101', () => {
  const { sites } = normalizeConfig({
    clients: [{ name: 'A', sites: [{ id: 'a', pages: ['https://a.example/'], websocket: 'wss://a.example/ws' }] }],
  });
  assert.deepEqual(sites[0].websocket, { url: 'wss://a.example/ws', okStatus: [101] });
});

test('a paused client pauses its sites', () => {
  const { sites } = normalizeConfig({ clients: [{ name: 'A', paused: true, sites: [{ id: 'a', pages: ['https://a.example/'] }] }] });
  assert.equal(sites[0].paused, true);
});

test('bad config fails loudly', () => {
  const one = (site) => ({ clients: [{ name: 'A', sites: [site] }] });
  assert.throws(() => normalizeConfig(one({ pages: ['https://a.example/'] })), /no "id"/);
  assert.throws(() => normalizeConfig(one({ id: 'a', pages: [] })), /at least one page/);
  assert.throws(() => normalizeConfig(one({ id: 'a', pages: ['ftp://a.example/'] })), /http\(s\)/);
  assert.throws(() => normalizeConfig(one({ id: 'a', pages: ['https://a.example/'], websocket: 'https://a.example/ws' })), /ws\(s\)/);
  assert.throws(
    () => normalizeConfig({ clients: [{ name: 'A', sites: [{ id: 'a', pages: ['https://a.example/'] }, { id: 'a', pages: ['https://b.example/'] }] }] }),
    /Duplicate/,
  );
  assert.throws(() => normalizeConfig({ clients: [] }), /No sites/);
});
