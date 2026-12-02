// Dashboard: pure helpers shared by the collector, the web server and the home probe.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseArpWindows, parseIpNeigh, parseRouteWindows, parseIpRoute, parsePing, parsePingStats, isPrivateMac, subnetHosts, cidr, ipToInt, intToIp, isWildcardOrPublic } from '../dashboard/lib/parse.mjs';
import { addSample, pickRange, latest, bumpHourly, hourlyWindow, emptySeries, MIN, Q, DAY } from '../dashboard/lib/series.mjs';
import { exposure, computeFindings, deviceKnown, acceptedItems, alertCategory, inQuietHours, ringCounts, DEFAULT_SETTINGS, EMPTY_DECISIONS } from '../dashboard/lib/findings.mjs';
import { planAlerts, alertMessages, EMPTY_ALERT_STATE } from '../dashboard/lib/alerts.mjs';
import { diffActivity, loginActivity } from '../dashboard/lib/activity.mjs';
import { siteBuckets, buildSiteRows, sitesLatencySeries, siteActivity } from '../dashboard/lib/sites.mjs';
import { demuxLogs, containerState, friendlyName, keepContainer } from '../dashboard/collector/docker.mjs';

const H = 3600_000;
const NOW = Date.UTC(2026, 5, 15, 12, 0, 30);

// ---------------------------------------------------------------- network parsers

test('parseArpWindows keeps dynamic unicast entries with their interface', () => {
  const text = [
    'Interface: 192.168.1.20 --- 0x7',
    '  Internet Address      Physical Address      Type',
    '  192.168.1.1           a4-2b-b0-11-22-33     dynamic',
    '  192.168.1.40          5E-11-22-33-44-55     dynamic',
    '  192.168.1.255         ff-ff-ff-ff-ff-ff     static',
    '  224.0.0.22            01-00-5e-00-00-16     static',
    '',
    'Interface: 172.20.0.1 --- 0x12',
    '  172.20.0.5            00-15-5d-aa-bb-cc     dynamic',
  ].join('\r\n');
  assert.deepEqual(parseArpWindows(text), [
    { ip: '192.168.1.1', mac: 'a4:2b:b0:11:22:33', iface: '192.168.1.20' },
    { ip: '192.168.1.40', mac: '5e:11:22:33:44:55', iface: '192.168.1.20' },
    { ip: '172.20.0.5', mac: '00:15:5d:aa:bb:cc', iface: '172.20.0.1' },
  ]);
});

test('parseIpNeigh skips failed and incomplete neighbours', () => {
  const text = [
    '192.168.1.1 dev wlan0 lladdr a4:2b:b0:11:22:33 REACHABLE',
    '192.168.1.50 dev wlan0 lladdr 3c:22:fb:00:11:22 STALE',
    '192.168.1.60 dev wlan0  FAILED',
    '192.168.1.70 dev wlan0 lladdr 3c:22:fb:00:11:23 FAILED',
    '192.168.1.80 dev wlan0 lladdr 33:33:00:00:00:01 STALE',
  ].join('\n');
  assert.deepEqual(parseIpNeigh(text), [
    { ip: '192.168.1.1', mac: 'a4:2b:b0:11:22:33', iface: 'wlan0' },
    { ip: '192.168.1.50', mac: '3c:22:fb:00:11:22', iface: 'wlan0' },
  ]);
});

test('isPrivateMac spots locally administered addresses', () => {
  assert.equal(isPrivateMac('5e:11:22:33:44:55'), true);
  assert.equal(isPrivateMac('DA-A1-19-00-00-01'), true);
  assert.equal(isPrivateMac('a4:2b:b0:11:22:33'), false);
});

test('parseRouteWindows picks the default route with the lowest metric', () => {
  const text = `IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.20     35
          0.0.0.0          0.0.0.0         10.8.0.1         10.8.0.5     5
===========================================================================`;
  assert.deepEqual(parseRouteWindows(text), { gateway: '10.8.0.1', localIp: '10.8.0.5' });
  assert.equal(parseRouteWindows('Active Routes:\nNone'), null);
});

test('parseIpRoute reads gateway, device and source address', () => {
  assert.deepEqual(parseIpRoute('default via 192.168.1.1 dev wlan0 proto dhcp src 192.168.1.20 metric 600\n'), { gateway: '192.168.1.1', iface: 'wlan0', localIp: '192.168.1.20' });
  assert.deepEqual(parseIpRoute('default via 10.0.0.1 dev eth0 proto static'), { gateway: '10.0.0.1', iface: 'eth0', localIp: null });
  assert.equal(parseIpRoute(''), null);
});

test('parsePing and parsePingStats handle Windows and Linux output', () => {
  const win = 'Reply from 1.1.1.1: bytes=32 time=12ms TTL=57\nReply from 1.1.1.1: bytes=32 time<1ms TTL=57\nRequest timed out.\n';
  assert.equal(parsePing(win), 12);
  assert.deepEqual(parsePingStats(win, 3), { ms: 6.5, loss: 1 - 2 / 3 });
  const linux = '64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=11.4 ms\n64 bytes from 1.1.1.1: icmp_seq=2 ttl=57 time=12.6 ms\n';
  assert.deepEqual(parsePingStats(linux, 2), { ms: 12, loss: 0 });
  assert.deepEqual(parsePingStats(linux), { ms: 12, loss: 0 });
  assert.deepEqual(parsePingStats('', 3), { ms: null, loss: 1 });
  assert.equal(parsePing('Destination host unreachable.'), null);
});

test('IPv4 helpers: ints, subnets and CIDR', () => {
  assert.equal(ipToInt('192.168.1.1'), 3232235777);
  assert.equal(intToIp(3232235777), '192.168.1.1');
  assert.equal(intToIp(ipToInt('255.255.255.255')), '255.255.255.255');

  const c24 = subnetHosts('192.168.1.20', '255.255.255.0');
  assert.equal(c24.length, 254);
  assert.equal(c24[0], '192.168.1.1');
  assert.equal(c24.at(-1), '192.168.1.254');

  const c22 = subnetHosts('10.0.5.9', '255.255.252.0');
  assert.equal(c22.length, 1022);
  assert.equal(c22[0], '10.0.4.1');
  assert.equal(c22.at(-1), '10.0.7.254');

  // a /16 is cut down to the /22 around our own address
  const c16 = subnetHosts('172.16.9.9', '255.255.0.0');
  assert.equal(c16.length, 1022);
  assert.equal(c16[0], '172.16.8.1');

  assert.equal(cidr('192.168.1.20', '255.255.255.0'), '192.168.1.0/24');
  assert.equal(cidr('10.0.5.9', '255.255.252.0'), '10.0.4.0/22');
});

test('isWildcardOrPublic: wildcards and public addresses count, loopback and private do not', () => {
  for (const a of ['0.0.0.0', '::', '*', '203.0.113.10']) assert.equal(isWildcardOrPublic(a), true, a);
  for (const a of ['127.0.0.1', '::1', '10.0.1.1', '172.17.0.1', '192.168.1.5']) assert.equal(isWildcardOrPublic(a), false, a);
});

// ---------------------------------------------------------------- series

test('addSample keeps numbers only and averages within a 15-minute bucket', () => {
  const s = emptySeries();
  const t0 = Math.floor(NOW / Q) * Q;
  addSample(s, t0, { cpu: 10, label: 'x', bad: NaN });
  addSample(s, t0 + MIN, { cpu: 20, mem: 50 });
  addSample(s, t0 + 2 * MIN, {}); // nothing numeric: no sample
  assert.equal(s.fine.length, 2);
  assert.deepEqual(s.fine[0], { t: t0, cpu: 10 });
  assert.equal(s.coarse.length, 1);
  assert.equal(s.coarse[0].cpu, 15);
  assert.equal(s.coarse[0].mem, 50);
  assert.deepEqual(s.coarse[0].n, { cpu: 2, mem: 1 });

  addSample(s, t0 + Q, { cpu: 40 });
  assert.equal(s.coarse.length, 2);
  assert.equal(s.coarse[1].t, t0 + Q);
});

test('addSample drops fine samples older than a day', () => {
  const s = emptySeries();
  addSample(s, NOW - DAY - MIN, { cpu: 1 });
  addSample(s, NOW, { cpu: 2 });
  assert.deepEqual(s.fine.map((x) => x.cpu), [2]);
  assert.equal(s.coarse.length, 2);
});

test('pickRange lays samples on a fixed grid with nulls for gaps', () => {
  const s = emptySeries();
  const end = Math.floor(NOW / MIN) * MIN;
  addSample(s, end + 10_000, { cpu: 10 });
  addSample(s, end + 20_000, { cpu: 30 });
  addSample(s, end - 60 * MIN, { cpu: 99 }); // one bucket before the window
  addSample(s, end - 5 * MIN, { mem: 40 });
  const r = pickRange(s, '1h', ['cpu', 'mem'], NOW);
  assert.equal(r.t.length, 60);
  assert.equal(r.step, MIN);
  assert.equal(r.t.at(-1), end);
  assert.equal(r.cpu.at(-1), 20);
  assert.equal(r.mem[54], 40);
  assert.equal(r.cpu.filter((v) => v != null).length, 1);
  assert.equal(pickRange(s, 'nope', ['cpu'], NOW).t.length, 144); // unknown range falls back to 24h
});

test('latest, bumpHourly and hourlyWindow', () => {
  const s = emptySeries();
  addSample(s, NOW - 2 * MIN, { cpu: 1, mem: 2 });
  addSample(s, NOW - MIN, { cpu: 3 });
  assert.equal(latest(s, 'mem').mem, 2);
  assert.equal(latest(s, 'cpu').cpu, 3);
  assert.equal(latest(s, 'disk'), null);

  const m = {};
  bumpHourly(m, NOW - 40 * DAY); // pruned by the later bumps
  bumpHourly(m, NOW);
  bumpHourly(m, NOW + 60_000, 2);
  bumpHourly(m, NOW - 2 * H);
  const w = hourlyWindow(m, 3, NOW);
  assert.deepEqual(w.map((x) => x.n), [1, 0, 3]);
  assert.equal(Object.keys(m).length, 2);
});

// ---------------------------------------------------------------- findings

const ctr = (over) => ({ id: over.name, name: over.name, label: over.name, state: 'h', restartCount: 0, ports: [], ips: [], ...over });

function snapshot(over = {}) {
  return {
    v: 1,
    t: NOW - 30_000,
    system: { info: { ip: '203.0.113.10', os: 'Ubuntu 24.04', kernel: '6.8', disks: [{ path: '/', pct: 40, usedB: 40e9, totalB: 100e9 }] }, sample: { cpu: 5, mem: 40 } },
    docker: {
      containers: [
        ctr({ name: 'proxy', ports: [{ ip: '0.0.0.0', port: 80, proto: 'tcp' }, { ip: '0.0.0.0', port: 443, proto: 'tcp' }] }),
        ctr({ name: 'coolify', label: 'coolify', ports: [{ ip: '0.0.0.0', port: 8000, proto: 'tcp' }] }),
        ctr({ name: 'realtime', ports: [{ ip: '203.0.113.10', port: 6001, proto: 'tcp' }] }),
        ctr({ name: 'db', ports: [{ ip: '127.0.0.1', port: 5432, proto: 'tcp' }] }),
        ctr({ name: 'old', state: 'e', ports: [{ ip: '0.0.0.0', port: 9999, proto: 'tcp' }] }),
      ],
    },
    security: {
      firewall: { installed: true, active: true, defaultIncoming: 'deny', allow: ['22/tcp', '80/tcp', '443/tcp'] },
      listening: [
        { proto: 'tcp', addr: '0.0.0.0', port: 22, proc: 'sshd' },
        { proto: 'tcp', addr: '0.0.0.0', port: 80, proc: 'docker-proxy' },
        { proto: 'tcp', addr: '0.0.0.0', port: 443, proc: 'docker-proxy' },
        { proto: 'tcp', addr: '0.0.0.0', port: 8000, proc: 'docker-proxy' },
        { proto: 'tcp', addr: '0.0.0.0', port: 9100, proc: 'node_exporter' },
        { proto: 'tcp', addr: '127.0.0.1', port: 3306, proc: 'mysqld' },
        { proto: 'udp', addr: '0.0.0.0', port: 51820, proc: null },
      ],
      sshd: { passwordAuth: 'no', kbdInteractive: 'no', permitRootLogin: 'prohibit-password' },
    },
    baseline: { sockets: ['tcp:22:sshd', 'tcp:9100:node_exporter', 'udp:51820:?'] },
    ...over,
  };
}
const byPort = (ports) => Object.fromEntries(ports.map((p) => [`${p.proto}/${p.port}`, p.cls]));

test('exposure classifies every public port against UFW and decisions', () => {
  const ports = exposure(snapshot());
  assert.deepEqual(byPort(ports), {
    'tcp/22': 'allowed',
    'tcp/80': 'allowed',
    'tcp/443': 'allowed',
    'tcp/6001': 'pinned', // published on one public IP on purpose
    'tcp/8000': 'bypass', // Docker on 0.0.0.0, not allowed by UFW
    'tcp/9100': 'blocked', // plain process, UFW drops it
    'udp/51820': 'blocked',
  });
  assert.equal(ports.find((p) => p.port === 8000).what, 'coolify');
  assert.equal(ports.find((p) => p.port === 22).what, 'SSH');

  const accepted = exposure(snapshot(), { ...EMPTY_DECISIONS, accepted: { 'port:tcp:8000': { t: 1 } } });
  assert.equal(byPort(accepted)['tcp/8000'], 'accepted');

  const fwOff = snapshot();
  fwOff.security.firewall = { installed: true, active: false, allow: [] };
  assert.equal(byPort(exposure(fwOff))['tcp/22'], 'open');
});

test('exposure marks ports the home probe reached from outside', () => {
  const ports = exposure(snapshot(), EMPTY_DECISIONS, { dediScan: { t: NOW, open: [8000, 22], closed: [9100] } });
  const r = Object.fromEntries(ports.map((p) => [p.port, p.reachable]));
  assert.equal(r[8000], true);
  assert.equal(r[9100], false);
  assert.equal(r[443], null);
  assert.equal(r[51820], null); // udp is never scanned
});

const keys = (fs) => fs.map((f) => f.key);

test('computeFindings: Docker ports bypassing UFW are critical until a scan shows them closed', () => {
  const { findings, checks } = computeFindings({ snap: snapshot(), now: NOW });
  const f = findings.find((x) => x.key === 'ports:bypass');
  assert.equal(f.sev, 'crit');
  assert.deepEqual(f.alertKeys, ['port:tcp:8000']);
  assert.match(f.detail, /8000 is coolify/);
  assert.equal(checks.find((c) => c.label.startsWith('No Docker ports')).state, 'crit');

  const closed = computeFindings({ snap: snapshot(), probe: { dediScan: { t: NOW, open: [], closed: [8000] } }, now: NOW });
  assert.equal(closed.findings.find((x) => x.key === 'ports:bypass').sev, 'warn');

  const ok = computeFindings({ snap: snapshot(), decisions: { accepted: { 'port:tcp:8000': { t: 1 } } }, now: NOW });
  assert.ok(!keys(ok.findings).includes('ports:bypass'));
  assert.equal(ok.checks.find((c) => c.label.startsWith('No Docker ports')).state, 'pass');
});

test('computeFindings: firewall off, SSH passwords and root login', () => {
  const s = snapshot();
  s.security.firewall = { installed: true, active: false, allow: [] };
  s.security.sshd = { passwordAuth: 'yes', kbdInteractive: 'no', permitRootLogin: 'yes' };
  const { findings } = computeFindings({ snap: s, now: NOW });
  assert.ok(keys(findings).includes('fw:off'));
  assert.ok(keys(findings).includes('ssh:password'));
  assert.ok(keys(findings).includes('ssh:root'));
  assert.equal(findings.find((f) => f.key === 'ports:bypass').title, 'Ports open to the internet');

  const accepted = computeFindings({ snap: s, decisions: { accepted: { 'fw:off': { t: 1 }, 'ssh:password': { t: 1 } } }, now: NOW });
  assert.ok(!keys(accepted.findings).includes('fw:off'));
  assert.ok(!keys(accepted.findings).includes('ssh:password'));
});

test('computeFindings: a stale snapshot is critical but never pushed', () => {
  const { findings } = computeFindings({ snap: snapshot({ t: NOW - 10 * 60_000 }), now: NOW });
  const f = findings.find((x) => x.key === 'collector:stale');
  assert.equal(f.sev, 'crit');
  assert.equal(f.noAlert, true);
});

test('computeFindings: accounts and keys need confirming once, then new ones are serious', () => {
  const s = snapshot();
  s.security.accounts = [
    { user: 'root', uid: 0, groups: ['root'], shell: 'bash', homeExists: true, keys: [{ type: 'ssh-ed25519', fingerprint: 'SHA256:aaa', comment: 'laptop' }] },
    { user: 'deploy', uid: 1000, groups: ['docker'], shell: 'bash', homeExists: true, keys: [] },
  ];
  const first = computeFindings({ snap: s, now: NOW });
  assert.equal(first.findings.find((f) => f.key === 'accounts:confirm').sev, 'confirm');
  assert.ok(keys(first.findings).includes('keys:confirm'));

  const confirmed = { accounts: ['root'], keys: ['root SHA256:aaa'] };
  s.security.accounts[0].keys.push({ type: 'ssh-rsa', fingerprint: 'SHA256:bbb', comment: '' });
  const later = computeFindings({ snap: s, decisions: confirmed, now: NOW });
  assert.equal(later.findings.find((f) => f.key === 'acct:deploy').sev, 'serious');
  assert.equal(later.findings.find((f) => f.key === 'key:root:SHA256:bbb').sev, 'serious');
  assert.ok(!keys(later.findings).includes('key:root:SHA256:aaa'));
});

test('computeFindings: logins from new places, skipping known, home and container IPs', () => {
  const s = snapshot();
  s.docker.containers[0].ips = ['10.0.1.5'];
  s.security.ssh = {
    knownIps: ['198.51.100.1'],
    logins: [
      { t: NOW - H, ip: '198.51.100.1', user: 'root', method: 'publickey' },
      { t: NOW - H, ip: '198.51.100.2', user: 'root', method: 'publickey' }, // home
      { t: NOW - H, ip: '10.0.1.5', user: 'root', method: 'publickey' }, // a container
      { t: NOW - H, ip: '198.51.100.9', user: 'root', method: 'publickey', fp: 'SHA256:aaa' },
    ],
  };
  const { findings } = computeFindings({ snap: s, probe: { publicIp: '198.51.100.2' }, now: NOW });
  assert.deepEqual(keys(findings).filter((k) => k.startsWith('login:')), ['login:198.51.100.9']);
});

test('computeFindings: new listening programs against the baseline', () => {
  const s = snapshot();
  s.security.listening.push({ proto: 'tcp', addr: '0.0.0.0', port: 6000, proc: 'evil' });
  const { findings, checks } = computeFindings({ snap: s, now: NOW });
  assert.deepEqual(keys(findings).filter((k) => k.startsWith('sock:')), ['sock:tcp:6000:evil']);
  assert.match(findings.find((f) => f.key === 'sock:tcp:6000:evil').detail, /UFW blocks it/);
  assert.equal(checks.find((c) => c.label === 'Listening sockets match baseline').state, 'warn');
});

test('computeFindings: container health, disks and memory', () => {
  const s = snapshot();
  s.docker.containers.push(ctr({ name: 'api', state: 'x', exitCode: 1, restartCount: 7 }), ctr({ name: 'worker', state: 'u', healthOutput: 'timeout\nmore' }));
  s.system.info.disks.push({ path: '/data', pct: 96, usedB: 960e9, totalB: 1000e9 });
  s.system.sample.mem = 95;
  const { findings } = computeFindings({ snap: s, now: NOW });
  const by = Object.fromEntries(findings.map((f) => [f.key, f]));
  assert.equal(by['ctr:restart:api'].sev, 'serious');
  assert.equal(by['ctr:unhealthy:worker'].meta, 'timeout');
  assert.equal(by['disk:/data'].sev, 'serious');
  assert.equal(by.mem.sev, 'warn');
  assert.ok(!by['disk:/']);
});

test('computeFindings: findings come out worst first', () => {
  const s = snapshot();
  s.security.updates = { security: 3, total: 10, unattendedInstalled: true, unattendedEnabled: false };
  s.security.accounts = [{ user: 'root', uid: 0, groups: [], shell: 'bash', homeExists: true, keys: [] }];
  const { findings } = computeFindings({ snap: s, now: NOW });
  const order = { crit: 0, serious: 1, warn: 2, confirm: 3, info: 4 };
  for (let i = 1; i < findings.length; i++) assert.ok(order[findings[i - 1].sev] <= order[findings[i].sev]);
  assert.ok(keys(findings).includes('apt:security'));
});

const dev = (mac, over = {}) => ({ mac, ip: '192.168.1.50', firstSeen: NOW - DAY, lastSeen: NOW - MIN, ...over });

test('computeFindings: home devices, confirm once then flag newcomers and intruders', () => {
  const probe = { receivedAt: NOW, net: { gateway: '192.168.1.1', dns: [] } };
  const devices = {
    'a4:2b:b0:11:22:33': dev('a4:2b:b0:11:22:33', { ip: '192.168.1.1', router: true }),
    '3c:22:fb:00:11:22': dev('3c:22:fb:00:11:22', { ip: '192.168.1.20' }),
  };
  const first = computeFindings({ snap: null, probe, devices, now: NOW });
  assert.equal(first.findings.find((f) => f.key === 'devices:confirm').sev, 'confirm');

  const decisions = { devicesConfirmedAt: NOW - H };
  devices['5e:11:22:33:44:55'] = dev('5e:11:22:33:44:55', { ip: '192.168.1.77', firstSeen: NOW - 10 * MIN, privateMac: true });
  devices['3c:22:fb:00:11:99'] = dev('3c:22:fb:00:11:99', { ip: '192.168.1.88', firstSeen: NOW - 10 * MIN, notMine: true });
  devices['3c:22:fb:00:11:aa'] = dev('3c:22:fb:00:11:aa', { ip: '192.168.1.89', firstSeen: NOW - 10 * MIN, name: 'Printer' });
  const { findings, checks } = computeFindings({ snap: null, probe, devices, decisions, now: NOW });
  const f = findings.find((x) => x.key === 'dev:5e:11:22:33:44:55');
  assert.equal(f.sev, 'warn');
  assert.match(f.detail, /private MAC/);
  assert.equal(findings.find((x) => x.key === 'intruder:3c:22:fb:00:11:99').sev, 'serious');
  assert.ok(!keys(findings).includes('dev:3c:22:fb:00:11:aa')); // named
  assert.ok(!keys(findings).includes('dev:3c:22:fb:00:11:22')); // there before confirming
  assert.equal(checks.find((c) => c.label === 'Home devices all known').state, 'warn');

  assert.equal(deviceKnown(devices['5e:11:22:33:44:55'], { ...decisions, accepted: { 'dev:5e:11:22:33:44:55': { t: 1 } } }), true);
});

test('computeFindings: risky ports on home devices', () => {
  const probe = { receivedAt: NOW, lanScanAt: NOW, net: { dns: [] } };
  const devices = { '3c:22:fb:00:11:22': dev('3c:22:fb:00:11:22', { ports: [80, 23, 445] }) };
  const { findings, checks } = computeFindings({ snap: null, probe, devices, decisions: { devicesConfirmedAt: NOW }, now: NOW });
  assert.deepEqual(keys(findings).filter((k) => k.startsWith('lanport:')), ['lanport:3c:22:fb:00:11:22:23', 'lanport:3c:22:fb:00:11:22:445']);
  assert.match(findings.find((f) => f.key.endsWith(':23')).detail, /plain text/);
  assert.equal(checks.find((c) => c.label === 'No risky ports on home devices').state, 'warn');
});

test('computeFindings: DNS and router changes at home', () => {
  const devices = { 'a4:2b:b0:99:99:99': dev('a4:2b:b0:99:99:99', { ip: '192.168.1.1', router: true }) };
  const probe = { receivedAt: NOW, net: { gateway: '192.168.1.1', dns: ['9.9.9.9', '1.1.1.1'] } };
  const decisions = { devicesConfirmedAt: NOW, dnsBaseline: ['1.1.1.1'], gatewayMac: 'a4:2b:b0:11:22:33' };
  const { findings, checks } = computeFindings({ snap: null, probe, devices, decisions, now: NOW });
  assert.equal(findings.find((f) => f.key === 'dns:1.1.1.1,9.9.9.9').sev, 'warn');
  assert.equal(findings.find((f) => f.key === 'gwmac:a4:2b:b0:99:99:99').sev, 'serious');
  assert.equal(checks.find((c) => c.label === 'Router identity unchanged').state, 'crit');

  const same = computeFindings({ snap: null, probe, devices, decisions: { ...decisions, dnsBaseline: ['1.1.1.1', '9.9.9.9'], gatewayMac: 'a4:2b:b0:99:99:99' }, now: NOW });
  assert.ok(!same.findings.some((f) => f.key.startsWith('dns:') || f.key.startsWith('gwmac:')));
  assert.equal(same.checks.find((c) => c.label === 'Router identity unchanged').state, 'pass');
});

test('computeFindings: ports open on the home IP, scanned from the dedi', () => {
  const s = snapshot({ homeScan: { t: NOW, ip: '198.51.100.2', open: [22, 8080], scanned: 40 } });
  const { findings } = computeFindings({ snap: s, now: NOW });
  const f = findings.find((x) => x.key === 'home:open');
  assert.equal(f.sev, 'crit');
  assert.deepEqual(f.alertKeys, ['homeport:22', 'homeport:8080']);
  const ok = computeFindings({ snap: s, decisions: { accepted: { 'homeport:22': { t: 1 }, 'homeport:8080': { t: 1 } } }, now: NOW });
  assert.ok(!keys(ok.findings).includes('home:open'));
});

test('acceptedItems, alertCategory and ringCounts', () => {
  const items = acceptedItems({ accepted: { 'port:tcp:8000': { t: 5, label: 'Coolify' } }, accounts: ['root', 'deploy'], accountsAt: 9, devicesConfirmedAt: 7 }, { a: { mac: 'a', firstSeen: 1, name: 'TV', ip: '192.168.1.9', namedAt: 3 } });
  assert.deepEqual(items.map((i) => i.kind), ['accounts', 'devices', 'port', 'device-name']);
  assert.match(items[0].label, /2 accounts confirmed: root, deploy/);

  assert.equal(alertCategory('port:tcp:22'), 'ports');
  assert.equal(alertCategory('key:root:SHA256:x'), 'access');
  assert.equal(alertCategory('ctr:restart:api'), 'containers');
  assert.equal(alertCategory('apt:security'), 'updates');
  assert.equal(alertCategory('gwmac:aa'), 'devices');
  assert.equal(alertCategory('homeport:22'), 'homeports');
  assert.equal(alertCategory('whatever'), 'system');

  assert.deepEqual(ringCounts([{ state: 'pass' }, { state: 'pass' }, { state: 'crit' }, { state: 'confirm' }, { state: 'other' }]), { crit: 1, warn: 0, confirm: 1, pass: 2, total: 4 });
});

test('inQuietHours handles windows that cross midnight', () => {
  const at = (h, m = 0) => new Date(2026, 0, 10, h, m).getTime();
  const night = { on: true, from: '23:00', to: '07:00' };
  assert.equal(inQuietHours(night, at(23, 30)), true);
  assert.equal(inQuietHours(night, at(3)), true);
  assert.equal(inQuietHours(night, at(7)), false);
  assert.equal(inQuietHours(night, at(12)), false);
  assert.equal(inQuietHours({ ...night, on: false }, at(3)), false);
  const lunch = { on: true, from: '12:00', to: '13:00' };
  assert.equal(inQuietHours(lunch, at(12, 30)), true);
  assert.equal(inQuietHours(lunch, at(13, 0)), false);
});

// ---------------------------------------------------------------- alerts

const F = (key, sev = 'crit', over = {}) => ({ key, sev, title: `T ${key}`, detail: `D ${key}`, ...over });

test('planAlerts pushes once when a finding opens and stays quiet while it is open', () => {
  let r = planAlerts([F('fw:off')], EMPTY_ALERT_STATE, DEFAULT_SETTINGS, NOW);
  assert.deepEqual(r.send.map((x) => x.key), ['fw:off']);
  r = planAlerts([F('fw:off')], r.state, DEFAULT_SETTINGS, NOW + MIN);
  assert.equal(r.send.length, 0);
  // closes, then reopens inside the 6-hour cooldown: no second push
  r = planAlerts([], r.state, DEFAULT_SETTINGS, NOW + 2 * MIN);
  assert.deepEqual(r.state.open, {});
  r = planAlerts([F('fw:off')], r.state, DEFAULT_SETTINGS, NOW + 3 * MIN);
  assert.equal(r.send.length, 0);
  assert.ok(r.state.open['fw:off']);
  // closes and reopens after the cooldown: pushes again
  r = planAlerts([], r.state, DEFAULT_SETTINGS, NOW + 4 * MIN);
  r = planAlerts([F('fw:off')], r.state, DEFAULT_SETTINGS, NOW + 7 * H);
  assert.equal(r.send.length, 1);
});

test('planAlerts skips noAlert and confirm findings', () => {
  const r = planAlerts([F('collector:stale', 'crit', { noAlert: true }), F('accounts:confirm', 'confirm')], EMPTY_ALERT_STATE, DEFAULT_SETTINGS, NOW);
  assert.equal(r.send.length, 0);
  assert.deepEqual(r.state.open, {});
});

test('planAlerts: muted findings are remembered so unmuting does not replay them', () => {
  const muted = { ...DEFAULT_SETTINGS, push: { ...DEFAULT_SETTINGS.push, warn: false } };
  let r = planAlerts([F('apt:security', 'warn')], EMPTY_ALERT_STATE, muted, NOW);
  assert.equal(r.send.length, 0);
  assert.ok(r.state.open['apt:security']);
  r = planAlerts([F('apt:security', 'warn')], r.state, DEFAULT_SETTINGS, NOW + MIN);
  assert.equal(r.send.length, 0);

  const noDevices = { ...DEFAULT_SETTINGS, categories: { ...DEFAULT_SETTINGS.categories, devices: false } };
  r = planAlerts([F('dev:aa', 'warn')], EMPTY_ALERT_STATE, noDevices, NOW);
  assert.equal(r.send.length, 0);
});

test('planAlerts: quiet hours hold all but critical, then push if still open', () => {
  const night = new Date(2026, 0, 10, 2, 0).getTime();
  const quiet = { ...DEFAULT_SETTINGS, quiet: { on: true, from: '23:00', to: '07:00' } };
  let r = planAlerts([F('apt:security', 'warn'), F('fw:off', 'crit')], EMPTY_ALERT_STATE, quiet, night);
  assert.deepEqual(r.send.map((x) => x.key), ['fw:off']);
  assert.equal(r.state.open['apt:security'], undefined);
  r = planAlerts([F('apt:security', 'warn'), F('fw:off', 'crit')], r.state, quiet, night + 6 * H);
  assert.deepEqual(r.send.map((x) => x.key), ['apt:security']);
});

test('planAlerts: one push per finding, and again when a new port joins it', () => {
  const ports = (...ks) => F('ports:bypass', 'crit', { alertKeys: ks });
  let r = planAlerts([ports('port:tcp:8000', 'port:tcp:6001')], EMPTY_ALERT_STATE, DEFAULT_SETTINGS, NOW);
  assert.equal(r.send.length, 1);
  r = planAlerts([ports('port:tcp:8000', 'port:tcp:6001')], r.state, DEFAULT_SETTINGS, NOW + MIN);
  assert.equal(r.send.length, 0);
  r = planAlerts([ports('port:tcp:8000', 'port:tcp:6001', 'port:tcp:9000')], r.state, DEFAULT_SETTINGS, NOW + 2 * MIN);
  assert.deepEqual(r.send.map((x) => x.key), ['port:tcp:9000']);
});

test('alertMessages: one message each, or a summary past the limit', () => {
  const send = [F('a', 'warn', { meta: 'M a' }), F('b', 'crit')].map((f) => ({ key: f.key, finding: f }));
  const msgs = alertMessages(send, { click: 'https://nw.test' });
  assert.equal(msgs.length, 2);
  assert.deepEqual(msgs[0], { title: 'Night Watch: T a', message: 'D a\nM a', priority: 3, tags: ['eyes'], click: 'https://nw.test' });
  assert.equal(msgs[1].priority, 5);

  const many = ['a', 'b', 'c', 'd'].map((k, i) => ({ key: k, finding: F(k, i === 2 ? 'serious' : 'warn') }));
  const [sum, ...rest] = alertMessages(many);
  assert.equal(rest.length, 0);
  assert.equal(sum.title, 'Night Watch: 4 new issues');
  assert.equal(sum.priority, 4);
  assert.equal(sum.message.split('\n').length, 4);
  assert.equal(sum.click, undefined);
});

// ---------------------------------------------------------------- activity

const run = (containers, over = {}) => ({ docker: { containers }, security: { updates: { security: 0 }, reboot: { required: false } }, system: { info: { uptimeS: 1000 } }, ...over });

test('diffActivity: deploys, removals and restarts', () => {
  const prev = run([ctr({ name: 'web-1', label: 'web', project: 'shop' }), ctr({ name: 'cron', label: 'cron' }), ctr({ name: 'api', label: 'api', restartCount: 1 })]);
  const cur = run([ctr({ name: 'web-2', label: 'web', project: 'shop' }), ctr({ name: 'api', label: 'api', restartCount: 2, exitCode: 137 })]);
  const noted = {};
  const out = diffActivity(prev, cur, { now: NOW, noted });
  assert.deepEqual(out.map((e) => e.title), ['Deployed shop', 'cron removed', 'api restarted']);
  assert.match(out[0].detail, /1 container replaced/);
  assert.match(out[2].detail, /Exit code 137/);
  assert.equal(noted.api, NOW);

  // the same container restarting again within the hour is not written twice
  const again = run([ctr({ name: 'web-2', label: 'web', project: 'shop' }), ctr({ name: 'api', label: 'api', restartCount: 3 })]);
  assert.equal(diffActivity(cur, again, { now: NOW + MIN, noted }).length, 0);
  assert.equal(diffActivity(cur, again, { now: NOW + 2 * H, noted }).length, 1);
});

test('diffActivity: health changes, updates, reboots', () => {
  const prev = run([ctr({ name: 'a', state: 'h' }), ctr({ name: 'b', state: 'u' })], { security: { updates: { security: 1 }, reboot: { required: false } }, system: { info: { uptimeS: 5000 } } });
  const cur = run([ctr({ name: 'a', state: 'u', healthOutput: 'curl failed' }), ctr({ name: 'b', state: 'h' })], { security: { updates: { security: 4 }, reboot: { required: true } }, system: { info: { uptimeS: 60 } } });
  const out = diffActivity(prev, cur, { now: NOW });
  assert.deepEqual(out.map((e) => [e.kind, e.title]), [
    ['warn', 'a became unhealthy'],
    ['good', 'b is healthy again'],
    ['warn', '3 new security updates'],
    ['warn', 'Reboot needed'],
    ['warn', 'The dedi rebooted'],
  ]);
  assert.deepEqual(diffActivity(null, cur, { now: NOW }), []);
});

test('loginActivity folds a busy session and skips containers', () => {
  const logins = [
    { t: NOW, ip: '198.51.100.2', user: 'root' },
    { t: NOW + 10 * MIN, ip: '198.51.100.2', user: 'root' },
    { t: NOW + 3 * H, ip: '198.51.100.2', user: 'root' },
    { t: NOW, ip: '10.0.1.5', user: 'root' },
  ];
  const out = loginActivity(logins, { containerIps: new Set(['10.0.1.5']), homeIp: '198.51.100.2' });
  assert.equal(out.length, 2);
  assert.equal(out[0].t, NOW + 10 * MIN);
  assert.equal(out[0].detail, '198.51.100.2 (home) · 2 sessions · Dedi');
  assert.equal(out[1].detail, '198.51.100.2 (home) · Dedi');
});

// ---------------------------------------------------------------- client sites

test('siteBuckets marks no data, failures and slow medians', () => {
  const start = NOW - 4 * H;
  const recs = [
    { t: start + 10, ok: true, ms: 200 },
    { t: start + H + 10, ok: false, ms: null },
    { t: start + H + 20, ok: true, ms: 100 },
    { t: start + 2 * H + 10, ok: true, ms: 5000 },
    { t: start + 2 * H + 20, ok: true, ms: 4000 },
  ];
  assert.deepEqual(siteBuckets(recs, { start, end: NOW, n: 4, slowMs: 3000 }), ['ok', 'dn', 'sl', 'nd']);
});

test('buildSiteRows: uptime, median, host match and paused sites', () => {
  const sites = [{ id: 's1', name: 'shop.com', pages: [{ url: 'https://shop.com' }] }, { id: 's2', name: 'old.com', paused: true }];
  const state = { sites: { s1: { status: 'up', ip: '203.0.113.10', lastCheckAt: NOW - MIN } } };
  const records = [
    { t: NOW - 3 * H, s: 's1', ok: true, ms: 300 },
    { t: NOW - 2 * H, s: 's1', ok: false, ms: null },
    { t: NOW - H, s: 's1', ok: true, ms: 500 },
    { t: NOW - 2 * DAY, s: 's1', ok: false, ms: null }, // outside 24h
  ];
  const [row, ...rest] = buildSiteRows(sites, state, records, { range: '24h', now: NOW, hostIp: '203.0.113.10' });
  assert.equal(rest.length, 0);
  assert.equal(row.url, 'https://shop.com');
  assert.equal(row.checks, 3);
  assert.equal(row.uptimePct, 66.67);
  assert.equal(row.p50Ms, 400);
  assert.equal(row.lastMs, 500);
  assert.equal(row.onHost, true);
  assert.equal(row.bars.length, 48);
  assert.equal(row.down, false);
});

test('sitesLatencySeries and siteActivity', () => {
  const grid = { t: [0, 10, 20], step: 10 };
  const recs = [{ t: 1, ok: true, ms: 100 }, { t: 2, ok: true, ms: 300 }, { t: 12, ok: false, ms: 9 }, { t: 25, ok: true, ms: 50 }];
  assert.deepEqual(sitesLatencySeries(recs, grid), [200, null, 50]);
  const events = [{ t: 1, type: 'down', siteId: 's1', error: 'timeout' }, { t: 2, type: 'recovered', site: 'other.com' }, { t: 3, type: 'slow' }];
  const out = siteActivity(events, new Map([['s1', { name: 'shop.com' }]]));
  assert.deepEqual(out.map((e) => [e.kind, e.title, e.detail]), [
    ['crit', 'shop.com went down', 'timeout'],
    ['good', 'other.com recovered', 'Site checks'],
  ]);
});

// ---------------------------------------------------------------- docker helpers

test('demuxLogs reads multiplexed frames and plain TTY output, dropping colour codes', () => {
  const frame = (stream, text) => {
    const body = Buffer.from(text);
    const h = Buffer.alloc(8);
    h[0] = stream;
    h.writeUInt32BE(body.length, 4);
    return Buffer.concat([h, body]);
  };
  const buf = Buffer.concat([frame(1, 'hello\n'), frame(2, '\x1b[31mboom\x1b[0m\n'), frame(1, 'part'), frame(1, 'ial\n')]);
  assert.deepEqual(demuxLogs(buf), ['hello', 'boom', 'partial']);
  assert.deepEqual(demuxLogs(Buffer.from('tty line 1\r\n\ntty line 2\n')), ['tty line 1', 'tty line 2']);
});

test('containerState maps Docker state and health to one letter', () => {
  assert.equal(containerState({ State: { Status: 'running', Health: { Status: 'healthy' } } }), 'h');
  assert.equal(containerState({ State: { Status: 'running', Health: { Status: 'unhealthy' } } }), 'u');
  assert.equal(containerState({ State: { Status: 'running', Health: { Status: 'starting' } } }), 's');
  assert.equal(containerState({ State: { Status: 'running' } }), 'r');
  assert.equal(containerState({ State: { Status: 'running' }, restartsRecent: true }), 'x');
  assert.equal(containerState({ State: { Status: 'restarting' } }), 'x');
  assert.equal(containerState({ State: 'exited' }), 'e');
});

test('friendlyName uses Coolify labels without the resource id', () => {
  assert.equal(friendlyName({ 'coolify.resourceName': 'shop-main-o12oalwcs808vz3f8u3b3uv6', 'com.docker.compose.service': 'db' }, 'x'), 'shop-main · db');
  assert.equal(friendlyName({ 'coolify.serviceName': 'plausible' }, 'x'), 'plausible');
  assert.equal(friendlyName({}, 'nginx'), 'nginx');
});

test('keepContainer hides finished, replaced and old exited containers', () => {
  const now = NOW;
  const c = (State, Status, over = {}) => ({ State, Status, Names: ['/job'], Labels: {}, Created: (now - DAY) / 1000, ...over });
  const running = new Set(['web']);
  assert.equal(keepContainer(c('running', 'Up 2 hours'), running, now), true);
  assert.equal(keepContainer(c('created', ''), running, now), false);
  assert.equal(keepContainer(c('exited', 'Exited (0) 3 hours ago'), running, now), false);
  assert.equal(keepContainer(c('exited', 'Exited (143) 3 hours ago'), running, now), false);
  assert.equal(keepContainer(c('exited', 'Exited (1) 3 hours ago'), running, now), true);
  assert.equal(keepContainer(c('exited', 'Exited (1) 3 hours ago', { Names: ['/web'] }), running, now), false); // a running copy replaced it
  assert.equal(keepContainer(c('exited', 'Exited (1) 9 days ago', { Created: (now - 9 * DAY) / 1000 }), running, now), false);
  assert.equal(keepContainer(c('dead', ''), running, now), true);
});
