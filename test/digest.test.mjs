import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildSummary, fallbackDigest, trackFindings } from '../src/digest.mjs';
import { DEFAULTS } from '../src/context.mjs';

const NOW = new Date('2026-11-30T07:30:00').getTime();
const HOUR = 3_600_000;
const site = (id, host, client = 'Glabbio', extra = {}) => ({
  id,
  name: host,
  client,
  domain: host.split('.').slice(-2).join('.'),
  pages: [{ url: `https://${host}/` }],
  websocket: null,
  wordpress: false,
  paused: false,
  ...extra,
});

function baseInput(overrides = {}) {
  const sites = [site('g', 'glabbio.com'), site('h', 'helixparty.com'), site('c', 'client.example', 'Acme', { wordpress: true })];
  const records = [];
  for (let i = 0; i < 10; i++) {
    for (const s of sites) records.push({ t: NOW - i * HOUR, s: s.id, ok: !(s.id === 'h' && i < 2), ms: 300 });
  }
  return {
    now: NOW,
    sites,
    records,
    events: [],
    state: { sites: {} },
    tls: [
      { host: 'glabbio.com', ok: true, daysLeft: 49, authorized: true },
      { host: 'helixparty.com', ok: true, daysLeft: 41, authorized: true },
      { host: 'client.example', ok: true, daysLeft: 9, authorized: true },
    ],
    domains: [
      { domain: 'glabbio.com', ok: true, daysLeft: 313 },
      { domain: 'helixparty.com', ok: true, daysLeft: 313 },
      { domain: 'client.example', ok: true, daysLeft: 20 },
    ],
    headers: [
      { site: 'g', ok: true, findings: [{ id: 'hsts-conflict', severity: 'warn', message: 'HSTS conflict' }] },
      { site: 'h', ok: true, findings: [{ id: 'hsts-missing', severity: 'warn', message: 'No HSTS' }, { id: 'csp-missing', severity: 'info', message: 'No CSP' }] },
      { site: 'c', ok: false, error: 'TIMEOUT', findings: [] },
    ],
    wordpress: [{ site: 'c', version: '6.4.2', latest: '6.7.1', exposed: true, behind: true }],
    findingsSeen: { g: { 'hsts-conflict': '2026-11-20' }, h: { 'hsts-missing': '2026-11-30' } },
    defaults: DEFAULTS,
    ...overrides,
  };
}

test('summary ranks action items by severity and marks old findings', () => {
  const s = buildSummary(baseInput());
  const sev = s.actionItems.map((i) => i.severity);
  assert.deepEqual(sev, [...sev].sort((a, b) => ['critical', 'high', 'medium', 'low'].indexOf(a) - ['critical', 'high', 'medium', 'low'].indexOf(b)));
  const cert = s.actionItems.find((i) => i.text.includes('certificate'));
  assert.equal(cert.severity, 'high');
  assert.equal(cert.site, 'client.example');
  const domain = s.actionItems.find((i) => i.text.startsWith('domain'));
  assert.equal(domain.severity, 'medium');
  assert.equal(s.actionItems.find((i) => i.text === 'HSTS conflict').new, false);
  assert.equal(s.actionItems.find((i) => i.text === 'No HSTS').new, true);
  assert.ok(s.actionItems.some((i) => i.text.includes('WordPress 6.4.2 is behind 6.7.1')));
  assert.ok(s.notes.some((n) => n.includes('header check failed')));
});

test('summary groups sites by client with uptime and latency', () => {
  const s = buildSummary(baseInput());
  assert.deepEqual(s.clients.map((c) => c.name), ['Glabbio', 'Acme']);
  const helix = s.clients[0].sites.find((x) => x.name === 'helixparty.com');
  assert.equal(helix.uptimePct, 80);
  assert.equal(helix.p50Ms, 300);
  assert.equal(helix.minorHeaderNotes, 1);
  assert.equal(s.clients[1].sites[0].wordpress, '6.4.2');
});

test('an open incident is the first action item; finished incidents are listed', () => {
  const input = baseInput({
    state: { sites: { h: { incident: { openedAt: NOW - 2 * HOUR, error: 'connection refused' } } } },
    events: [{ t: NOW - 5 * HOUR, type: 'recovered', siteId: 'g', openedAt: NOW - 6 * HOUR, durationMs: 12 * 60_000, error: 'HTTP 502' }],
  });
  const s = buildSummary(input);
  assert.equal(s.actionItems[0].severity, 'critical');
  assert.match(s.actionItems[0].text, /down for 2 h: connection refused/);
  const g = s.clients[0].sites.find((x) => x.name === 'glabbio.com');
  assert.deepEqual(g.incidents.map((i) => i.lasted), ['12 min']);
});

test('slow sites are flagged from 24 h median', () => {
  const input = baseInput();
  input.records = input.records.map((r) => (r.s === 'g' ? { ...r, ms: 4200 } : r));
  const s = buildSummary(input);
  assert.ok(s.actionItems.some((i) => i.site === 'glabbio.com' && i.text.startsWith('slow')));
});

test('one slow check after a fresh install is not enough to call a site slow', () => {
  const input = baseInput();
  input.records = input.sites.map((x) => ({ t: NOW - HOUR, s: x.id, ok: true, ms: 5018 }));
  const s = buildSummary(input);
  assert.ok(!s.actionItems.some((i) => i.text.startsWith('slow')));
});

test('paused sites are listed but not checked', () => {
  const input = baseInput();
  input.sites[2].paused = true;
  const s = buildSummary(input);
  assert.deepEqual(s.clients[1].sites, [{ name: 'client.example', paused: true }]);
  assert.ok(!s.actionItems.some((i) => i.site === 'client.example'));
});

test('fallback digest: new items as bullets, old ones on one line, one line per client', () => {
  const text = fallbackDigest(buildSummary(baseInput()));
  const lines = text.split('\n');
  assert.ok(lines[0].startsWith('• client.example: TLS certificate'));
  assert.ok(lines.some((l) => l.startsWith('Still open: glabbio.com (HSTS conflict)')));
  assert.ok(lines.some((l) => l === 'Glabbio: 2/2 up, uptime 80% lowest'));
  assert.ok(lines.some((l) => l.startsWith('Acme: 1/1 up')));
  assert.ok(Buffer.byteLength(text) < 3800);
});

test('fallback digest with nothing to do says so first', () => {
  const input = baseInput({ headers: [], wordpress: [], tls: [], domains: [] });
  input.records = input.records.map((r) => ({ ...r, ok: true }));
  const text = fallbackDigest(buildSummary(input));
  assert.ok(text.startsWith('Nothing needs action.'));
});

test('trackFindings keeps first-seen dates and reports fixes', () => {
  const seen = { g: { 'hsts-conflict': '2026-11-20', 'csp-missing': '2026-11-20' } };
  const fixed = trackFindings(
    seen,
    [
      { site: 'g', ok: true, findings: [{ id: 'hsts-conflict' }, { id: 'nosniff-missing' }] },
      { site: 'x', ok: false, findings: [] },
    ],
    '2026-11-30',
  );
  assert.deepEqual(seen.g, { 'hsts-conflict': '2026-11-20', 'nosniff-missing': '2026-11-30' });
  assert.deepEqual(fixed, [{ site: 'g', id: 'csp-missing' }]);
  assert.equal(seen.x, undefined);
});
