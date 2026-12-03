// Dashboard: the Clients page. NPM routes, client grouping from sites.json, expiry, and buildClients.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseNginxRoutes, collectRoutes } from '../dashboard/collector/routes.mjs';
import { clientGroups, latestExpiry } from '../dashboard/collector/sites.mjs';
import { npmDataDir } from '../dashboard/collector/docker.mjs';
import { normalizeConfig } from '../src/context.mjs';
import { buildClients, serviceName, initials, hue, slugify } from '../dashboard/lib/clients.mjs';
import { computeFindings } from '../dashboard/lib/findings.mjs';
import { diffActivity } from '../dashboard/lib/activity.mjs';

const NOW = Date.UTC(2026, 11, 2, 18, 0, 0);
const DAY = 86_400_000;
const iso = (t) => new Date(t).toISOString();

// ---------------------------------------------------------------- routes

const NPM_HOST = `# ------------------------------------------------------------
# foam.example.com, www.foam.example.com
# ------------------------------------------------------------
map $scheme $hsts_header {
    https   "max-age=63072000; preload";
}

server {
  set $forward_scheme http;
  set $server         "client-o12oalwcs808vz3f8u3b3uv6";
  set $port           80;

  listen 80;
  listen 443 ssl;
  server_name foam.example.com www.foam.example.com;

  location / {
    include conf.d/include/proxy.conf;
  }
}
`;

const CUSTOM = `# hand-written blocks
server {
  listen 443 ssl;
  server_name Shop.Example.org; # the shop
  set $up shop-api;
  location / { proxy_pass http://$up:3000; }
}
server {
  listen 80;
  server_name redirect.example.org;
  return 301 https://$host$request_uri;
}
server {
  server_name _ 203.0.113.9;
  location / { proxy_pass http://203.0.113.7:8080; }
}
server {
  server_name raw.example.org;
  location / { proxy_pass http://198.51.100.20:8787/; }
}
`;

test('parseNginxRoutes: NPM proxy hosts and hand-written blocks, redirects and catch-alls left out', () => {
  assert.deepEqual(parseNginxRoutes(NPM_HOST), [{ hosts: ['foam.example.com', 'www.foam.example.com'], to: 'client-o12oalwcs808vz3f8u3b3uv6', port: 80 }]);
  assert.deepEqual(parseNginxRoutes(CUSTOM), [
    { hosts: ['shop.example.org'], to: 'shop-api', port: 3000 },
    { hosts: ['raw.example.org'], to: '198.51.100.20', port: 8787 },
  ]);
  assert.deepEqual(parseNginxRoutes(''), []);
  // an upstream still behind an unknown variable is not a route
  assert.deepEqual(parseNginxRoutes('server { server_name a.example.org; proxy_pass http://$nope; }'), []);
});

test('collectRoutes: proxy host files in number order, then custom includes', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'nw-routes-'));
  try {
    mkdirSync(join(dir, 'nginx', 'proxy_host'), { recursive: true });
    mkdirSync(join(dir, 'nginx', 'custom'), { recursive: true });
    writeFileSync(join(dir, 'nginx', 'proxy_host', '10.conf'), NPM_HOST.replace(/foam/g, 'late'));
    writeFileSync(join(dir, 'nginx', 'proxy_host', '2.conf'), NPM_HOST);
    writeFileSync(join(dir, 'nginx', 'proxy_host', 'notes.txt'), 'server { server_name skip.example.org; set $server x; }');
    writeFileSync(join(dir, 'nginx', 'custom', 'http.conf'), 'include /data/nginx/custom/clients.conf;\ninclude /data/nginx/custom/missing.conf;\n');
    writeFileSync(join(dir, 'nginx', 'custom', 'clients.conf'), CUSTOM);
    const { routes, errors } = await collectRoutes(dir);
    assert.deepEqual(
      routes.map((r) => [r.hosts[0], r.to, r.file]),
      [
        ['foam.example.com', 'client-o12oalwcs808vz3f8u3b3uv6', 'proxy_host/2.conf'],
        ['late.example.com', 'client-o12oalwcs808vz3f8u3b3uv6', 'proxy_host/10.conf'],
        ['shop.example.org', 'shop-api', 'custom/clients.conf'],
        ['raw.example.org', '198.51.100.20', 'custom/clients.conf'],
      ],
    );
    assert.deepEqual(errors, []);
    const none = await collectRoutes(join(dir, 'nope'));
    assert.deepEqual(none.routes, []);
    assert.equal(none.errors.length, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('npmDataDir: the host folder of a running NPM container', () => {
  const list = [{ Image: 'redis:7', State: 'running' }, { Image: 'jc21/nginx-proxy-manager:latest', State: 'running' }];
  const inspected = [{ Mounts: [{ Destination: '/data', Source: '/srv/redis' }] }, { Mounts: [{ Destination: '/etc/letsencrypt', Source: '/srv/le' }, { Destination: '/data', Source: '/opt/docker/npm/data' }] }];
  assert.equal(npmDataDir(list, inspected), '/opt/docker/npm/data');
  assert.equal(npmDataDir([{ ...list[1], State: 'exited' }], [inspected[1]]), null);
  // a locally rebuilt image is still found by its container name
  assert.equal(npmDataDir([{ Image: 'local/hardened:20261110', Names: ['/nginx-proxy-manager'], State: 'running' }], [inspected[1]]), '/opt/docker/npm/data');
});

// ---------------------------------------------------------------- sites.json and reports

test('clientGroups: kinds, projects and domains from sites.json; clients without sites are fine', () => {
  const raw = {
    clients: [
      { name: 'Alpha', kind: 'game', projects: ['alpha', 5, ''], domains: ['Play.Example.com'], sites: [{ id: 'a', name: 'alpha.example.com', pages: [{ url: 'https://Alpha.Example.com/' }, { url: 'https://alpha.example.com/x' }] }] },
      { name: 'Beta', kind: 'nonsense' },
    ],
  };
  const g = clientGroups(raw, normalizeConfig(raw));
  assert.deepEqual(g.groups, [
    { name: 'Alpha', kind: 'game', projects: ['alpha'], domains: ['play.example.com'] },
    { name: 'Beta', kind: 'client', projects: [], domains: [] },
  ]);
  assert.equal(g.sites.length, 1);
  assert.equal(g.sites[0].client, 'Alpha');
  assert.equal(g.sites[0].pages, 2);
  assert.deepEqual(g.sites[0].hosts, ['alpha.example.com']);
});

test('latestExpiry: certificates and registrations from the newest daily report', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'nw-exp-'));
  try {
    mkdirSync(join(dir, 'reports'));
    writeFileSync(join(dir, 'reports', '2026-12-01.json'), JSON.stringify({ raw: { tls: [{ host: 'old.example.com', validTo: iso(NOW) }] } }));
    writeFileSync(
      join(dir, 'reports', '2026-12-02.json'),
      JSON.stringify({ raw: { tls: [{ host: 'Foam.example.com', validTo: iso(NOW + 39 * DAY), issuer: "Let's Encrypt", subject: 'x', ok: true }, { nohost: 1 }], domains: [{ domain: 'foam.example.com', expiresAt: iso(NOW + 420 * DAY), registrar: 'Registrar X', daysLeft: 420 }] } }),
    );
    writeFileSync(join(dir, 'reports', 'notes.json'), '{}');
    const e = await latestExpiry(dir, { certWarnDays: 10 });
    assert.equal(e.day, '2026-12-02');
    assert.equal(e.certWarnDays, 10);
    assert.equal(e.domainWarnDays, 30);
    assert.deepEqual(e.tls, [{ host: 'foam.example.com', validTo: iso(NOW + 39 * DAY), issuer: "Let's Encrypt", ok: true }]);
    assert.deepEqual(e.domains, [{ domain: 'foam.example.com', expiresAt: iso(NOW + 420 * DAY), registrar: 'Registrar X' }]);
    const none = await latestExpiry(join(dir, 'nope'));
    assert.deepEqual(none, { day: null, certWarnDays: 14, domainWarnDays: 30, tls: [], domains: [] });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------- buildClients

test('names: services, initials, hues and slugs', () => {
  assert.equal(serviceName({ name: 'api-o12oalwcs808vz3f8u3b3uv6', project: 'foam' }), 'api');
  assert.equal(serviceName({ name: 'api-ad6xgsv36orvutxe82p3hbjj-20261201T190000', project: 'allfavor' }), 'api');
  assert.equal(serviceName({ name: 'shop-worker-1', project: 'shop' }), 'worker');
  assert.equal(serviceName({ name: 'wj33to8h5r7mvze03qcxcw1a-mail-1', project: 'wj33to8h5r7mvze03qcxcw1a' }), 'mail');
  assert.equal(serviceName({ name: 'nginx-proxy-manager', project: 'nginx-proxy-manager' }), 'nginx-proxy-manager');
  // a bare Coolify id falls back to the resource name
  assert.equal(serviceName({ name: 'mkgskcgo4kg840kk0gss44go-062215339143', project: 'shop', label: 'shop-site' }), 'shop-site');
  assert.equal(serviceName({ name: 'mkgskcgo4kg840kk0gss44go', project: 'shop', label: 'mkgskcgo4kg840kk0gss44go' }), 'mkgskcgo4kg840kk0gss44go');
  assert.equal(initials('Foam Solutions'), 'FS');
  assert.equal(initials('StarLedger'), 'SL');
  assert.equal(initials('Noderith'), 'NO');
  assert.equal(hue('Foam Solutions'), hue('Foam Solutions'));
  assert.ok(hue('x') >= 160 && hue('x') <= 300);
  assert.equal(slugify('DK Landscape Management'), 'dk-landscape-management');
});

const FOAM = 'o12oalwcs808vz3f8u3b3uv6';
const STAR = 'e7r0r5f2tsju14kj9c6hgv0n';
const LOOSE = 'abcdefghijklmnopqrstuvwx';
const ctr = (name, project, nets, extra = {}) => ({ id: name.slice(0, 12), name, label: extra.label ?? name, project, state: 'r', image: 'app:latest', created: NOW - 22 * DAY, startedAt: NOW - 22 * DAY, restartCount: 0, ports: [], nets, refs: [], ...extra });

function fixture() {
  const containers = [
    ctr(`client-${FOAM}`, 'foam', [{ net: 'proxy', names: ['client'] }, { net: FOAM, names: ['client'] }]),
    ctr(`api-${FOAM}`, 'foam', [{ net: FOAM, names: ['api'] }], { refs: ['postgres'], startedAt: NOW - 2 * 3600_000 }),
    ctr(`postgres-${FOAM}`, 'foam', [{ net: FOAM, names: ['postgres'] }], { image: 'postgres:16-alpine', state: 'h', health: 'healthy' }),
    ctr(`web-${STAR}`, 'star-ledger', [{ net: 'proxy', names: ['web'] }, { net: STAR, names: ['web'] }], { refs: ['api'] }),
    ctr(`api-${STAR}`, 'star-ledger', [{ net: 'proxy', names: ['api'] }, { net: STAR, names: ['api'] }]),
    ctr('nginx-proxy-manager', 'nginx-proxy-manager', [{ net: 'proxy', names: ['npm'] }], { image: 'local/hardened:20261110', ports: [{ port: 80 }, { port: 443 }] }),
    ctr('coolify', 'source', [{ net: 'coolify', names: ['coolify'] }], { image: 'ghcr.io/coollabsio/coolify:4' }),
    ctr('coolify-sentinel', null, [], { image: 'ghcr.io/coollabsio/sentinel:0.0.16' }),
    ctr(`${LOOSE}-api-1`, LOOSE, [{ net: 'proxy', names: ['shop-api'] }]),
    ctr(`mc-k1q2w3e4r5t6y7u8i9o0p1a2`, 'blocky', [], { image: 'itzg/minecraft-server:java21', ports: [{ port: 25565 }] }),
    ctr(`frontend-v10k26v5gvz5x96zztb0tuxp`, 'noderith', [{ net: 'proxy', names: ['frontend'] }], { state: 'u', healthOutput: 'curl: (7) Failed to connect\nmore' }),
  ];
  const routes = [
    { hosts: ['foam.example.com', 'www.foam.example.com'], to: `client-${FOAM}`, port: 80 },
    { hosts: ['starledger.example.com'], to: `web-${STAR}`, port: 80 },
    { hosts: ['shop.starledger.example.com'], to: 'shop-api', port: 3000 },
    { hosts: ['coolify.example.com'], to: 'coolify', port: 8080 },
    { hosts: ['watch.example.org'], to: '198.51.100.1', port: 8787 },
    { hosts: ['noderith.example.net'], to: 'frontend-v10k26v5gvz5x96zztb0tuxp', port: 80 },
    { hosts: ['_', '203.0.113.5'], to: 'nowhere', port: 80 },
    { hosts: ['x.203-0-113-5.sslip.io'], to: 'nowhere', port: 80 },
  ];
  const bars = Array(48).fill('ok');
  bars[37] = 'dn';
  const sites = {
    slowMs: 3000,
    count: 2,
    ranges: {
      '24h': { rows: [{ id: 'foam', name: 'foam.example.com', status: 'up', down: false, slow: false, lastMs: 143, p50Ms: 126, uptimePct: 99.65, checks: 288, bars }, { id: 'star', name: 'starledger.example.com', status: 'up', down: false, slow: false, lastMs: 80, p50Ms: 70, uptimePct: 100, checks: 288, bars: Array(48).fill('ok') }] },
      '30d': { rows: [{ id: 'foam', uptimePct: 99.42, checks: 8000, p50Ms: 120 }, { id: 'star', uptimePct: 100, checks: 8000, p50Ms: 70 }] },
    },
    clients: {
      groups: [
        { name: 'Foam Solutions', kind: 'client', projects: [], domains: [] },
        { name: 'StarLedger', kind: 'client', projects: [], domains: [] },
        { name: 'Night Watch', kind: 'infra', projects: [], domains: ['watch.example.org'] },
      ],
      sites: [
        { id: 'foam', name: 'foam.example.com', client: 'Foam Solutions', domain: 'foam.example.com', paused: false, pages: 1, hosts: ['foam.example.com'] },
        { id: 'star', name: 'starledger.example.com', client: 'StarLedger', domain: 'starledger.example.com', paused: false, pages: 2, hosts: ['starledger.example.com'] },
      ],
    },
    expiry: {
      day: '2026-12-02',
      certWarnDays: 14,
      domainWarnDays: 30,
      tls: [{ host: 'foam.example.com', validTo: iso(NOW + 39 * DAY + 3600_000), issuer: "Let's Encrypt", ok: true }],
      domains: [
        { domain: 'foam.example.com', expiresAt: iso(NOW + 420 * DAY + 3600_000), registrar: 'Registrar X' },
        { domain: 'starledger.example.com', expiresAt: iso(NOW + 20 * DAY + 3600_000), registrar: 'Registrar Y' },
      ],
    },
  };
  return { t: NOW, docker: { containers }, routes, sites };
}

function build(decisions = {}, activity = []) {
  const snap = fixture();
  const { findings } = computeFindings({ snap, decisions, now: NOW });
  return buildClients({ snap, findings, activity, decisions, now: NOW });
}

test('buildClients: projects land with the right client, kind and reason', () => {
  const v = build();
  const by = Object.fromEntries(v.list.map((c) => [c.name, c]));
  assert.deepEqual(
    v.list.map((c) => [c.name, c.kind, c.tone]),
    [
      ['Foam Solutions', 'client', 'warn'],
      ['Noderith', 'client', 'warn'],
      ['StarLedger', 'client', 'warn'],
      ['Blocky', 'game', 'good'],
      ['Coolify', 'infra', 'good'],
      ['Nginx Proxy Manager', 'infra', 'good'],
      ['Night Watch', 'infra', 'good'],
    ],
  );
  assert.deepEqual(by['Foam Solutions'].projects, [{ name: 'foam', how: 'auto', services: 3, coolify: true }]);
  assert.deepEqual(by.Coolify.projects.map((p) => p.name).sort(), ['coolify-sentinel', 'source']);
  assert.equal(by['Foam Solutions'].reasons[0].text, '"api" shared on proxy');
  assert.equal(by['Foam Solutions'].findings[0], 'ctrname:proxy:api');
  assert.equal(by.Noderith.reasons[0].text, 'frontend health check failing');
  assert.equal(by.StarLedger.reasons[0].text, 'Domain renews in 20 days');
  assert.equal(by['Nginx Proxy Manager'].routesN, 6);
  assert.equal(v.coolifyUrl, 'https://coolify.example.com');
  assert.deepEqual(v.names, ['Foam Solutions', 'Noderith', 'StarLedger', 'Blocky']);
});

test('buildClients: domains, uptime, expiry and the services table', () => {
  const foam = build().list.find((c) => c.slug === 'foam-solutions');
  assert.deepEqual(
    foam.domains.map((d) => [d.name, d.watched, d.to]),
    [['foam.example.com', true, ['client']]],
  );
  assert.equal(foam.watched, 1);
  assert.equal(foam.up30, 99.42);
  assert.equal(foam.up24, 99.65);
  assert.equal(foam.p50, 126);
  assert.equal(foam.lastMs, 143);
  assert.equal(foam.bars24.length, 24);
  assert.equal(foam.bars24[18], 'dn');
  assert.equal(foam.bars24.filter((b) => b === 'dn').length, 1);
  assert.deepEqual(foam.cert, { days: 39, host: 'foam.example.com', issuer: "Let's Encrypt" });
  assert.equal(foam.reg.days, 420);
  assert.equal(foam.reg.registrar, 'Registrar X');
  assert.deepEqual(
    foam.services.map((s) => [s.svc, s.role, s.onProxy, s.routes]),
    [
      ['client', null, true, ['foam.example.com']],
      ['api', null, false, []],
      ['postgres', 'database', false, []],
    ],
  );
});

test('buildClients: the path a visit takes, with the shared name flagged', () => {
  const foam = build().list.find((c) => c.name === 'Foam Solutions');
  assert.equal(foam.paths.length, 1);
  const p = foam.paths[0];
  assert.deepEqual(
    p.cols.map((col) => col.map((n) => n.svc ?? n.name)),
    [['foam.example.com'], ['client'], ['api'], ['postgres']],
  );
  assert.equal(p.cols[1][0].net, 'proxy');
  assert.equal(p.cols[0][0].status, 'up');
  assert.deepEqual(
    p.links.map((l) => [l.label, l.warn]),
    [
      ['NPM', false],
      ['"api"', true],
      ['postgres', false],
    ],
  );
  assert.deepEqual(
    p.links[1].ghosts.map((g) => [g.client, g.svc, g.slug]),
    [['StarLedger', 'api', 'starledger']],
  );
  assert.deepEqual(foam.clashes, [{ name: 'api', net: 'proxy', front: 'client', down: false, holders: ['StarLedger'] }]);

  // A route to the host itself (not a container)
  const nw = build().list.find((c) => c.name === 'Night Watch');
  assert.deepEqual(nw.domains.map((d) => [d.name, d.to]), [['watch.example.org', ['this server · port 8787']]]);
  assert.equal(nw.paths[0].cols[1][0].kind, 'host');
});

test('buildClients: a client never shows up as a clash holder on its own page', () => {
  const snap = fixture();
  // a third project also puts an "api" on the shared network, so StarLedger's web is at risk too
  snap.docker.containers.push(ctr('api-gggggggggggggggggggggggg', 'gamma', [{ net: 'proxy', names: ['api'] }]));
  // an unassigned staging copy on someone else's subdomain: the subdomain's name wins over the domain
  snap.docker.containers.push(ctr('stagingzzzzzzzzzzzzzzzzz-web-1', 'stagingzzzzzzzzzzzzzzzzz', [{ net: 'proxy', names: ['foam-staging'] }]));
  snap.routes.push({ hosts: ['foam.starledger.example.com'], to: 'foam-staging', port: 80 });
  const { findings } = computeFindings({ snap, now: NOW });
  const v = buildClients({ snap, findings, now: NOW });
  const star = v.list.find((c) => c.name === 'StarLedger');
  const foam = v.list.find((c) => c.name === 'Foam Solutions');
  assert.deepEqual(star.clashes.map((x) => x.holders), [['Gamma']]);
  assert.deepEqual(foam.clashes.map((x) => x.holders), [['StarLedger', 'Gamma']]);
  assert.deepEqual(star.paths[0].links[1].ghosts.map((g) => g.client), ['Gamma']);
  assert.equal(v.unassigned.find((u) => u.project === 'stagingzzzzzzzzzzzzzzzzz').guess, 'Foam Solutions');
});

test('buildClients: a link named by a prefixed alias reads as the service name', () => {
  const snap = fixture();
  snap.docker.containers.push(
    ctr('shop-api-1', 'shop', [{ net: 'shop_default', names: ['api'] }], { refs: ['shop-platform-postgres', 'cache'] }),
    ctr('shop-postgres-1', 'shop', [{ net: 'shop_default', names: ['postgres', 'shop-platform-postgres'] }]),
    ctr('shop-redis-1', 'shop', [{ net: 'shop_default', names: ['redis', 'cache'] }]),
  );
  snap.routes.push({ hosts: ['shop.example.net'], to: 'shop-api-1', port: 3000 });
  const { findings } = computeFindings({ snap, now: NOW });
  const shop = buildClients({ snap, findings, now: NOW }).list.find((c) => c.slug === 'shop');
  // the alias drops its prefix; an alias that isn't a form of the service name stays as written
  assert.deepEqual(shop.paths[0].links[1].label.split(', ').sort(), ['cache', 'postgres']);
});

test('buildClients: unassigned Coolify projects get a guess; the user can assign them', () => {
  const v = build();
  assert.deepEqual(v.unassigned, [{ project: LOOSE, label: `${LOOSE}-api-1`, services: 1, domains: ['shop.starledger.example.com'], guess: 'StarLedger' }]);
  const mine = build({ clientAssign: { [LOOSE]: { client: 'StarLedger', t: NOW } } });
  assert.deepEqual(mine.unassigned, []);
  const star = mine.list.find((c) => c.name === 'StarLedger');
  assert.deepEqual(
    star.projects.map((p) => [p.name, p.how]),
    [
      ['star-ledger', 'auto'],
      [LOOSE, 'you'],
    ],
  );
  assert.ok(star.domains.some((d) => d.name === 'shop.starledger.example.com'));
  // a new name makes a new client
  const fresh = build({ clientAssign: { [LOOSE]: { client: 'Shop Co', t: NOW } } });
  assert.equal(fresh.list.find((c) => c.name === 'Shop Co').projects[0].how, 'you');
});

test('buildClients: activity matched by container, site and project; older deploys from start times', () => {
  const activity = [
    { t: NOW - 3600_000, kind: 'crit', title: 'api restarted', detail: 'Exit code 1 · Dedi', area: 'Dedi', ctrs: [`api-${FOAM}`] },
    { t: NOW - 2 * 3600_000, kind: 'crit', title: 'api restarted', detail: 'Exit code 1 · Dedi', area: 'Dedi', ctrs: [`api-${FOAM}`] },
    { t: NOW - 4 * 3600_000, kind: 'crit', title: 'foam.example.com went down', detail: 'timeout', area: 'Sites', siteId: 'foam' },
    { t: NOW - 5 * 3600_000, kind: 'good', title: 'Put x under Foam Solutions', detail: 'Clients page', project: 'foam' },
    { t: NOW - 6 * 3600_000, kind: 'info', title: 'Something else', area: 'Dedi' },
    { t: NOW - 7 * 3600_000, kind: 'crit', title: 'starledger.example.com went down', area: 'Sites', siteId: 'star' },
  ];
  const foam = build({}, activity).list.find((c) => c.name === 'Foam Solutions');
  assert.deepEqual(
    foam.activity.map((a) => [a.title, a.n]),
    [
      ['api restarted', 2],
      ['foam.example.com went down', 1],
      ['Put x under Foam Solutions', 1],
      ['Deployed 3 services', 1],
    ],
  );
  // the api's later start already has a feed entry, so no made-up "restarted" for it
  assert.ok(!foam.activity.some((a) => a.title === 'api restarted' && a.n === 1));
});

test('buildClients: totals for the KPI tiles', () => {
  const k = build().kpis;
  assert.equal(k.clients, 3);
  assert.equal(k.games, 1);
  assert.equal(k.infra, 3);
  assert.equal(k.needLook, 3);
  assert.equal(k.uptime30, 99.71);
  assert.deepEqual(k.lowest, { name: 'Foam Solutions', slug: 'foam-solutions', pct: 99.42 });
  assert.deepEqual(k.renewal, { days: 20, domain: 'starledger.example.com', registrar: 'Registrar Y', client: 'StarLedger', slug: 'starledger' });
  // foam, starledger, shop (unassigned, not counted), coolify, watch, noderith
  assert.equal(k.domains, 5);
  assert.equal(k.watched, 2);
});

test('buildClients: nothing collected yet', () => {
  const v = buildClients({ now: NOW });
  assert.deepEqual(v.list, []);
  assert.deepEqual(v.unassigned, []);
  assert.equal(v.kpis.uptime30, null);
  assert.equal(v.kpis.renewal, null);
});

test('diffActivity: entries name the containers they are about', () => {
  const a = { name: 'api-1', label: 'api', project: 'foam', state: 'h', restartCount: 0, startedAt: 1 };
  const prev = { docker: { containers: [a] } };
  const cur = { docker: { containers: [{ ...a, restartCount: 1, startedAt: 2 }, { name: 'web-1', label: 'web', project: 'foam', state: 'h', restartCount: 0 }] } };
  const out = diffActivity(prev, cur, { now: NOW });
  assert.deepEqual(out.find((e) => e.kind === 'info').ctrs, ['web-1']);
  assert.deepEqual(out.find((e) => e.kind === 'crit').ctrs, ['api-1']);
});
