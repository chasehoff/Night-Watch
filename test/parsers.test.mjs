import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeHeaders } from '../src/checks/headers.mjs';
import { parseRdap, parseWhois, whoisLookup, checkDomain } from '../src/checks/domain.mjs';
import { parseGeneratorVersion, parseFeedVersion, compareVersions } from '../src/checks/wordpress.mjs';
import { pool, fmtDuration, daysUntil, daysText, guessRegistrableDomain } from '../src/util.mjs';

const ids = (findings) => findings.map((f) => f.id);

test('missing HSTS is a warning', () => {
  const f = analyzeHeaders(['Content-Type', 'text/html']);
  assert.ok(ids(f).includes('hsts-missing'));
  assert.equal(f.find((x) => x.id === 'hsts-missing').severity, 'warn');
});

test('HSTS sent twice with different values is a warning (glabbio.com today)', () => {
  const f = analyzeHeaders([
    'Strict-Transport-Security', 'max-age=31536000',
    'Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload',
  ]);
  const conflict = f.find((x) => x.id === 'hsts-conflict');
  assert.equal(conflict.severity, 'warn');
  assert.match(conflict.message, /2 times/);
  assert.ok(!ids(f).includes('hsts-missing'));
});

test('identical duplicate HSTS is only informational', () => {
  const f = analyzeHeaders(['strict-transport-security', 'max-age=63072000', 'Strict-Transport-Security', 'max-age=63072000']);
  assert.ok(ids(f).includes('hsts-duplicate'));
  assert.ok(!ids(f).includes('hsts-conflict'));
});

test('short HSTS max-age is flagged', () => {
  assert.ok(ids(analyzeHeaders(['Strict-Transport-Security', 'max-age=300'])).includes('hsts-short'));
  assert.ok(!ids(analyzeHeaders(['Strict-Transport-Security', 'max-age=31536000'])).includes('hsts-short'));
});

test('a well-configured response has no warnings', () => {
  const f = analyzeHeaders([
    'Strict-Transport-Security', 'max-age=63072000; includeSubDomains',
    'Content-Security-Policy', "default-src 'self'",
    'X-Content-Type-Options', 'nosniff',
  ]);
  assert.deepEqual(f, []);
});

test('parseRdap reads expiry and registrar', () => {
  const now = new Date('2026-11-30T00:00:00Z').getTime();
  const r = parseRdap(
    {
      events: [
        { eventAction: 'registration', eventDate: '2020-01-01T00:00:00Z' },
        { eventAction: 'expiration', eventDate: '2027-01-15T00:00:00Z' },
      ],
      entities: [{ roles: ['registrar'], vcardArray: ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'Example Registrar, Inc.']]] }],
    },
    now,
  );
  assert.equal(r.expiresAt, '2027-01-15T00:00:00Z');
  assert.equal(r.daysLeft, 46);
  assert.equal(r.registrar, 'Example Registrar, Inc.');
});

test('parseRdap copes with no expiry event', () => {
  assert.deepEqual(parseRdap({}), { expiresAt: null, daysLeft: null, registrar: null });
});

const CO_WHOIS = [
  'Domain Name: STARLEDGER.CO',
  'Registry Domain ID: D123-CO',
  'Registry Expiry Date: 2027-05-08T23:59:59.0Z',
  'Registrar: GoDaddy.com, LLC',
  'Registrant Email: Please query the RDDS service of the Registrar of Record',
].join('\r\n');

test('parseWhois reads registry expiry and registrar', () => {
  const now = new Date('2026-11-30T00:00:00Z').getTime();
  assert.deepEqual(parseWhois(CO_WHOIS, now), {
    expiresAt: '2027-05-08T23:59:59.000Z',
    daysLeft: 159,
    registrar: 'GoDaddy.com, LLC',
  });
});

test('parseWhois accepts the registrar-style field and rejects junk dates', () => {
  assert.equal(parseWhois('Registrar Registration Expiration Date: 2027-01-02T00:00:00Z').expiresAt, '2027-01-02T00:00:00.000Z');
  assert.equal(parseWhois('Expiration Date: not a date').expiresAt, null);
  assert.deepEqual(parseWhois('No match for domain'), { expiresAt: null, daysLeft: null, registrar: null });
});

test('whoisLookup follows the IANA referral to the registry server', async () => {
  const asked = [];
  const query = async (server, q) => {
    asked.push(`${server} ${q}`);
    return server === 'whois.iana.org' ? 'domain: CO\nwhois:        whois.registry.co\n' : CO_WHOIS;
  };
  const r = await whoisLookup('example-test.co', { query });
  assert.deepEqual(asked, ['whois.iana.org co', 'whois.registry.co example-test.co']);
  assert.equal(r.ok, true);
  assert.equal(r.source, 'whois');
  assert.equal(r.expiresAt, '2027-05-08T23:59:59.000Z');
});

test('whoisLookup reports a reply without an expiry date', async () => {
  const query = async (server) => (server === 'whois.iana.org' ? 'whois: whois.nic.zz\n' : 'No match');
  const r = await whoisLookup('missing.zz', { query });
  assert.deepEqual(r, { domain: 'missing.zz', ok: false, error: 'WHOIS_NO_EXPIRY' });
});

const rdapOk = async () => ({
  ok: true,
  json: async () => ({ events: [{ eventAction: 'expiration', eventDate: '2027-03-01T00:00:00Z' }] }),
});
const rdap404 = async () => ({ ok: false, status: 404 });

test('checkDomain uses RDAP when it answers, without asking WHOIS', async () => {
  let whoisCalls = 0;
  const r = await checkDomain('example.com', { fetchImpl: rdapOk, whois: async () => (whoisCalls++, { ok: false }) });
  assert.equal(r.ok, true);
  assert.equal(r.source, 'rdap');
  assert.equal(whoisCalls, 0);
});

test('checkDomain falls back to WHOIS when RDAP has no answer', async () => {
  const whois = async (domain) => ({ domain, ok: true, source: 'whois', expiresAt: '2027-05-08T23:59:59.000Z', daysLeft: 159, registrar: null });
  const r = await checkDomain('starledger.co', { fetchImpl: rdap404, whois });
  assert.equal(r.source, 'whois');
  assert.equal(r.daysLeft, 159);
});

test('checkDomain names both failures when neither source answers', async () => {
  const whois = async (domain) => ({ domain, ok: false, error: 'WHOIS_TIMEOUT' });
  const r = await checkDomain('nowhere.zz', { fetchImpl: rdap404, whois });
  assert.deepEqual(r, { domain: 'nowhere.zz', ok: false, error: 'RDAP_HTTP_404, WHOIS_TIMEOUT' });
});

test('WordPress version from generator meta, either attribute order', () => {
  assert.equal(parseGeneratorVersion('<meta name="generator" content="WordPress 6.4.2" />'), '6.4.2');
  assert.equal(parseGeneratorVersion("<meta content='WordPress 6.5' name='generator'>"), '6.5');
  assert.equal(parseGeneratorVersion('<meta name="generator" content="Hugo 0.120">'), null);
});

test('WordPress version from the feed generator tag', () => {
  assert.equal(parseFeedVersion('<generator>https://wordpress.org/?v=6.7.1</generator>'), '6.7.1');
  assert.equal(parseFeedVersion('<rss></rss>'), null);
});

test('compareVersions treats missing parts as zero', () => {
  assert.equal(compareVersions('6.4', '6.4.0'), 0);
  assert.equal(compareVersions('6.4.1', '6.4.2'), -1);
  assert.equal(compareVersions('6.10', '6.9.9'), 1);
});

test('pool keeps input order and respects the limit', async () => {
  let inFlight = 0;
  let peak = 0;
  const out = await pool([30, 10, 20, 5], 2, async (ms, i) => {
    inFlight++;
    peak = Math.max(peak, inFlight);
    await new Promise((r) => setTimeout(r, ms));
    inFlight--;
    return i;
  });
  assert.deepEqual(out, [0, 1, 2, 3]);
  assert.equal(peak, 2);
  assert.deepEqual(await pool([], 4, async () => 1), []);
});

test('formatting helpers', () => {
  assert.equal(fmtDuration(30_000), '1 min');
  assert.equal(fmtDuration(12 * 60_000), '12 min');
  assert.equal(fmtDuration(125 * 60_000), '2 h 5 min');
  assert.equal(fmtDuration(72 * 3_600_000), '3 days');
  assert.equal(daysUntil('2026-12-10T00:00:00Z', new Date('2026-11-30T00:00:00Z').getTime()), 10);
  assert.equal(daysText(0), 'today');
  assert.equal(daysText(1), 'in 1 day');
  assert.equal(daysText(-2), 'expired 2 days ago');
});

test('guessRegistrableDomain', () => {
  assert.equal(guessRegistrableDomain('app.helixparty.com'), 'helixparty.com');
  assert.equal(guessRegistrableDomain('glabbio.com'), 'glabbio.com');
  assert.equal(guessRegistrableDomain('www.shop.example.co.uk'), 'example.co.uk');
  assert.equal(guessRegistrableDomain('a.b.io'), 'b.io');
});
