import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildAlerts, describeCheck, siteErrorText, certAlert, domainAlert } from '../src/alerts.mjs';

const site = (id, url, extra = {}) => ({ id, name: new URL(url).hostname, client: 'Acme', pages: [{ url }], websocket: null, ...extra });
const sites = [
  site('a', 'https://a.example/'),
  site('b', 'https://b.example/'),
  site('c', 'https://c.example/'),
  site('d', 'https://d.example/'),
];
const byId = new Map(sites.map((s) => [s.id, s]));
const down = (siteId, ip) => ({ type: 'down', siteId, ip, openedAt: 0, error: 'connection refused' });
const up = (siteId, ip) => ({ type: 'recovered', siteId, ip, openedAt: 0, durationMs: 12 * 60_000, error: 'connection refused' });

test('a single failing site gets its own high-priority push', () => {
  const [a] = buildAlerts([down('a', '1.1.1.1')], byId);
  assert.equal(a.kind, 'down');
  assert.equal(a.title, 'a.example is down');
  assert.equal(a.priority, 4);
  assert.match(a.message, /connection refused/);
  assert.equal(a.click, 'https://a.example/');
});

test('two or more sites down on the same IP become one grouped push', () => {
  const alerts = buildAlerts([down('a', '1.1.1.1'), down('b', '1.1.1.1'), down('c', '1.1.1.1'), down('d', '9.9.9.9')], byId);
  assert.equal(alerts.length, 2);
  const group = alerts.find((x) => x.siteIds.length === 3);
  assert.equal(group.title, '3 sites down on the same server');
  assert.equal(group.priority, 5);
  assert.match(group.message, /1\.1\.1\.1/);
  assert.match(group.message, /a\.example/);
  const single = alerts.find((x) => x.siteIds.length === 1);
  assert.equal(single.title, 'd.example is down');
});

test('sites with no known IP are never grouped together', () => {
  const alerts = buildAlerts([down('a', null), down('b', null)], byId);
  assert.equal(alerts.length, 2);
});

test('recoveries are grouped the same way and report downtime', () => {
  const alerts = buildAlerts([up('a', '1.1.1.1'), up('b', '1.1.1.1')], byId);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].kind, 'recovered');
  assert.match(alerts[0].message, /12 min/);
  const [single] = buildAlerts([up('c', '2.2.2.2')], byId);
  assert.equal(single.title, 'c.example is back up');
  assert.equal(single.priority, 3);
  assert.match(single.message, /Down for 12 min/);
});

test('down and recovered events in the same run are not mixed', () => {
  const alerts = buildAlerts([down('a', '1.1.1.1'), up('b', '1.1.1.1')], byId);
  assert.deepEqual(alerts.map((x) => x.kind).sort(), ['down', 'recovered']);
});

test('describeCheck explains each failure in plain words', () => {
  assert.equal(describeCheck({ ok: false, error: 'TIMEOUT' }, { timeoutMs: 10_000 }), 'no response within 10 s');
  assert.equal(describeCheck({ ok: false, error: 'BAD_STATUS', kind: 'http', status: 502, statusText: 'Bad Gateway' }), 'HTTP 502 Bad Gateway');
  assert.equal(describeCheck({ ok: false, error: 'BAD_STATUS', kind: 'ws', status: 502 }), 'handshake answered HTTP 502');
  assert.equal(
    describeCheck({ ok: false, error: 'EXPECT_MISSING', kind: 'http', status: 200, expect: 'Glabbio LLC' }),
    'HTTP 200, but the page no longer contains "Glabbio LLC"',
  );
  assert.equal(describeCheck({ ok: false, error: 'CERT_HAS_EXPIRED' }), 'TLS certificate has expired');
  assert.equal(describeCheck({ ok: false, error: 'WEIRD_CODE' }), 'WEIRD_CODE');
});

test('siteErrorText labels which page failed when a site has several checks', () => {
  const s = site('x', 'https://x.example/', {
    pages: [{ url: 'https://x.example/' }, { url: 'https://x.example/contact' }],
    websocket: { url: 'wss://x.example/ws' },
  });
  const text = siteErrorText({
    site: s,
    checks: [
      { ok: true, kind: 'http', url: 'https://x.example/' },
      { ok: false, kind: 'http', url: 'https://x.example/contact', error: 'BAD_STATUS', status: 500 },
      { ok: false, kind: 'ws', url: 'wss://x.example/ws', error: 'TIMEOUT' },
    ],
  });
  assert.equal(text, '/contact: HTTP 500; WebSocket: no response within 10 s');
});

test('siteErrorText has no label for a one-page site', () => {
  const s = site('y', 'https://y.example/');
  assert.equal(siteErrorText({ site: s, checks: [{ ok: false, kind: 'http', url: 'https://y.example/', error: 'ECONNREFUSED' }] }), 'connection refused');
});

test('certificate and domain warnings escalate when close', () => {
  assert.equal(certAlert('a.example', { daysLeft: 10, validTo: '2026-12-10T00:00:00Z' }).priority, 3);
  assert.equal(certAlert('a.example', { daysLeft: 5, validTo: '2026-12-05T00:00:00Z' }).priority, 4);
  assert.match(certAlert('a.example', { daysLeft: 1, validTo: '2026-12-01T00:00:00Z' }).title, /expires in 1 day$/);
  assert.equal(domainAlert('a.example', { daysLeft: 20, expiresAt: '2026-12-20T00:00:00Z' }).priority, 3);
  assert.equal(domainAlert('a.example', { daysLeft: 3, expiresAt: '2026-12-03T00:00:00Z' }).priority, 4);
});
