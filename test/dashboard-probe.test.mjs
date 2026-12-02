// Dashboard: the home probe's helpers and the server side that folds its reports in.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pool, inSubnet, cleanHostname, dnsHost, checkServerUrl, loadConfig, sameNetwork } from '../dashboard/probe/probe.mjs';
import { applyProbeReport, dediScanPlan, normMac, DEDI_SCAN_EVERY_MS, DEDI_SCAN_MIN_GAP_MS } from '../dashboard/server/probe.mjs';
import { emptySeries } from '../dashboard/lib/series.mjs';

const MIN = 60_000;
const NOW = Date.UTC(2026, 5, 15, 12, 0, 0);

// ---------------------------------------------------------------- probe helpers

test('pool keeps input order and never runs more than n at once', async () => {
  let inFlight = 0;
  let peak = 0;
  const out = await pool([30, 5, 20, 1, 10, 2], 3, async (ms, i) => {
    inFlight++;
    peak = Math.max(peak, inFlight);
    await new Promise((r) => setTimeout(r, ms));
    inFlight--;
    return i * 10;
  });
  assert.deepEqual(out, [0, 10, 20, 30, 40, 50]);
  assert.equal(peak, 3);
  assert.deepEqual(await pool([], 4, async () => 1), []);
});

test('inSubnet compares network parts', () => {
  assert.equal(inSubnet('192.168.1.200', '192.168.1.0', '255.255.255.0'), true);
  assert.equal(inSubnet('192.168.2.1', '192.168.1.0', '255.255.255.0'), false);
  assert.equal(inSubnet('10.0.7.254', '10.0.4.0', '255.255.252.0'), true);
  assert.equal(inSubnet('10.0.8.1', '10.0.4.0', '255.255.252.0'), false);
});

test('cleanHostname strips router suffixes and drops junk and Docker names', () => {
  assert.equal(cleanHostname('Pixel-8.lan.', '192.168.1.5'), 'Pixel-8');
  assert.equal(cleanHostname('printer.home.arpa', '192.168.1.5'), 'printer');
  assert.equal(cleanHostname('nas.fritz.box', '192.168.1.5'), 'nas');
  assert.equal(cleanHostname('tv.local', '192.168.1.5'), 'tv');
  assert.equal(cleanHostname('desktop', '192.168.1.5'), 'desktop');
  assert.equal(cleanHostname('192.168.1.5', '192.168.1.5'), null);
  assert.equal(cleanHostname('10.0.0.9.lan', '192.168.1.5'), null);
  assert.equal(cleanHostname('host.docker.internal', '192.168.1.5'), null);
  assert.equal(cleanHostname('gateway.docker.internal.', '192.168.1.5'), null);
  assert.equal(cleanHostname('kubernetes.docker.internal', '192.168.1.5'), null);
  assert.equal(cleanHostname('bad\u0007name', '192.168.1.5'), null);
  assert.equal(cleanHostname('', '192.168.1.5'), null);
  assert.equal(cleanHostname(undefined, '192.168.1.5'), null);
  assert.equal(cleanHostname('x'.repeat(100), '192.168.1.5').length, 80);
});

test('dnsHost strips ports and brackets', () => {
  assert.equal(dnsHost('1.1.1.1'), '1.1.1.1');
  assert.equal(dnsHost('1.1.1.1:53'), '1.1.1.1');
  assert.equal(dnsHost('[::1]:53'), '::1');
  assert.equal(dnsHost('fe80::1%eth0'), 'fe80::1%eth0');
});

test('checkServerUrl wants https, or http on localhost only', () => {
  assert.equal(checkServerUrl('https://nw.example.com'), null);
  assert.equal(checkServerUrl('http://localhost:8787'), null);
  assert.equal(checkServerUrl('http://127.0.0.1:8787'), null);
  assert.equal(checkServerUrl('http://[::1]:8787'), null);
  assert.match(checkServerUrl('http://nw.example.com'), /https/);
  assert.match(checkServerUrl('ftp://localhost'), /https/);
  assert.match(checkServerUrl('nw.example.com'), /not a web address/);
});

test('loadConfig reads the file (BOM and all), with flags and env taking precedence', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'nw-probe-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'config.json');
  writeFileSync(file, '﻿' + JSON.stringify({ server: 'https://nw.test///', token: ' nwp_abc \n' }));

  const a = loadConfig(['--config', file], {});
  assert.equal(a.file, file);
  assert.equal(a.dir, dir);
  assert.equal(a.server, 'https://nw.test');
  assert.equal(a.token, 'nwp_abc');

  const b = loadConfig([], { NW_PROBE_CONFIG: file, NW_PROBE_SERVER: 'https://other.test', NW_PROBE_TOKEN: 'nwp_env' });
  assert.equal(b.server, 'https://other.test');
  assert.equal(b.token, 'nwp_env');

  const missing = loadConfig(['--config', join(dir, 'nope.json')], {});
  assert.equal(missing.server, '');
  assert.equal(missing.token, '');

  writeFileSync(file, '{ not json');
  assert.throws(() => loadConfig(['--config', file], {}), /Can't read/);
});

test('sameNetwork: subnet and gateway address decide, not the router MAC', () => {
  const home = { cidr: '192.168.1.0/24', gateway: '192.168.1.1', gatewayMac: 'aa' };
  assert.equal(sameNetwork(null, { cidr: 'x' }), true);
  assert.equal(sameNetwork(home, { cidr: '192.168.1.0/24', gateway: '192.168.1.1', gatewayMac: 'bb' }), true);
  assert.equal(sameNetwork(home, { cidr: '10.0.0.0/24', gateway: '10.0.0.1' }), false);
  assert.equal(sameNetwork(home, { cidr: '192.168.1.0/24', gateway: '192.168.1.254' }), false);
});

// ---------------------------------------------------------------- report intake

const ROUTER = 'a4:2b:b0:11:22:33';
const SELF = '3c:22:fb:00:11:22';
const PHONE = '5e:11:22:33:44:55';

const report = (over = {}) => ({
  version: '1.0.0',
  host: 'desk',
  os: 'Windows',
  intervalSec: 60,
  self: { ip: '192.168.1.20', mac: SELF.toUpperCase().replace(/:/g, '-') },
  net: { localIp: '192.168.1.20', gateway: '192.168.1.1', netmask: '255.255.255.0', cidr: '192.168.1.0/24', dns: ['1.1.1.1', '192.168.1.1'], iface: 'Wi-Fi' },
  latency: { target: '1.1.1.1', ms: 12.5, loss: 0 },
  gateway: { ms: 2, loss: 0 },
  ...over,
});

const sweep = (devices) => ({ sweep: { devices } });

test('normMac normalizes and refuses broadcast, zero and multicast addresses', () => {
  assert.equal(normMac('A4-2B-B0-11-22-33'), ROUTER);
  assert.equal(normMac('a42bb0112233'), ROUTER);
  assert.equal(normMac('ff:ff:ff:ff:ff:ff'), null);
  assert.equal(normMac('00:00:00:00:00:00'), null);
  assert.equal(normMac('01:00:5e:00:00:16'), null);
  assert.equal(normMac('a4:2b:b0'), null);
  assert.equal(normMac(42), null);
});

test('applyProbeReport: the first sweep fills the registry and sets baselines silently', () => {
  const series = emptySeries();
  const r = applyProbeReport({
    report: report(
      sweep([
        { ip: '192.168.1.1', mac: ROUTER },
        { ip: '192.168.1.20', mac: SELF, hostname: 'desk' },
        { ip: '192.168.1.40', mac: PHONE, hostname: 'Pixel\u0000' },
        { ip: '8.8.8.8', mac: '3c:22:fb:00:11:99' }, // not on a private network
        { ip: '192.168.1.41', mac: 'ff:ff:ff:ff:ff:ff' },
        { ip: '999.1.1.1', mac: '3c:22:fb:00:11:98' },
      ]),
    ),
    series,
    publicIp: '198.51.100.2',
    now: NOW,
  });
  assert.deepEqual(Object.keys(r.devices).sort(), [PHONE, SELF, ROUTER].sort());
  assert.equal(r.devices[ROUTER].router, true);
  assert.equal(r.devices[SELF].self, true);
  assert.equal(r.devices[SELF].os, 'Windows');
  assert.equal(r.devices[PHONE].privateMac, true);
  assert.equal(r.devices[PHONE].hostname, 'Pixel');
  assert.deepEqual(r.activity.map((a) => a.title), ['Home probe found 3 devices']);
  assert.equal(r.decisionsChanged, true);
  assert.deepEqual(r.decisions.dnsBaseline, ['1.1.1.1', '192.168.1.1']);
  assert.equal(r.decisions.gatewayMac, ROUTER);
  assert.equal(r.probe.publicIp, '198.51.100.2');
  assert.equal(r.probe.self.mac, SELF);
  assert.equal(r.probe.sweepAt, NOW);
  assert.equal(r.probe.lanScanAt, null);
  assert.deepEqual(series.fine.at(-1), { t: NOW, lat: 12.5, gw: 2, loss: 0, online: 3 });
});

test('applyProbeReport: after confirming, a new device is called out', () => {
  const first = applyProbeReport({ report: report(sweep([{ ip: '192.168.1.1', mac: ROUTER }])), now: NOW });
  const decisions = { ...first.decisions, devicesConfirmedAt: NOW };
  const r = applyProbeReport({ report: report(sweep([{ ip: '192.168.1.1', mac: ROUTER }, { ip: '192.168.1.40', mac: PHONE }])), prevProbe: first.probe, devices: first.devices, decisions, now: NOW + 5 * MIN });
  assert.deepEqual(r.activity.map((a) => [a.kind, a.title, a.detail]), [['warn', 'New device on your network', '192.168.1.40 · private MAC · Home']]);
  assert.equal(r.decisionsChanged, false);
  assert.equal(r.devices[ROUTER].firstSeen, NOW);
  assert.equal(r.devices[ROUTER].lastSeen, NOW + 5 * MIN);
});

test('applyProbeReport: a device that moved IP keeps its record', () => {
  const first = applyProbeReport({ report: report(sweep([{ ip: '192.168.1.40', mac: PHONE }])), now: NOW });
  const r = applyProbeReport({ report: report(sweep([{ ip: '192.168.1.41', mac: PHONE }])), prevProbe: first.probe, devices: first.devices, decisions: first.decisions, now: NOW + MIN });
  assert.equal(r.devices[PHONE].ip, '192.168.1.41');
  assert.equal(r.devices[PHONE].firstSeen, NOW);
  assert.deepEqual(r.activity, []);
});

test('applyProbeReport: LAN scan results land on online devices only, cleaned up', () => {
  const devices = {
    [PHONE]: { mac: PHONE, ip: '192.168.1.40', firstSeen: NOW - MIN, lastSeen: NOW - MIN },
    [SELF]: { mac: SELF, ip: '192.168.1.20', firstSeen: NOW - MIN, lastSeen: NOW - 60 * MIN }, // offline
  };
  const r = applyProbeReport({ report: report({ lanScan: { results: { '192.168.1.40': [445, 23, 23, 70000, 'x'], '192.168.1.20': [3389], '192.168.1.99': [21] } } }), devices, now: NOW });
  assert.deepEqual(r.devices[PHONE].ports, [23, 445]);
  assert.equal(r.devices[SELF].ports, undefined);
  assert.equal(r.probe.lanScanAt, NOW);
});

test('applyProbeReport: home IP changes, private IPs ignored, dedi scan kept between reports', () => {
  const prevProbe = { publicIp: '198.51.100.2', sweepAt: NOW - MIN, dediScan: { t: NOW - 10 * MIN, host: '203.0.113.10', open: [22], closed: [] } };
  const r = applyProbeReport({ report: report(), prevProbe, publicIp: '198.51.100.7', now: NOW });
  assert.deepEqual(r.activity.map((a) => a.detail), ['198.51.100.2 → 198.51.100.7 · Home']);
  assert.deepEqual(r.probe.dediScan, prevProbe.dediScan);
  assert.equal(r.probe.sweepAt, NOW - MIN);

  const priv = applyProbeReport({ report: report(), prevProbe, publicIp: '127.0.0.1', now: NOW });
  assert.equal(priv.probe.publicIp, '198.51.100.2');
  assert.deepEqual(priv.activity, []);

  const scanned = applyProbeReport({ report: report({ dediScan: { host: '203.0.113.10', open: [22, 8000, 8000], closed: [9100, -1] } }), prevProbe, now: NOW });
  assert.deepEqual(scanned.probe.dediScan, { t: NOW, host: '203.0.113.10', open: [22, 8000], closed: [9100] });
});

test('applyProbeReport rejects malformed fields instead of storing them', () => {
  const r = applyProbeReport({
    report: { host: 'x'.repeat(500), net: { localIp: 'nope', gateway: '1.2.3', cidr: 'evil', dns: ['1.1.1.1', '<script>', 5] }, latency: { ms: -5, loss: 3 }, intervalSec: 1 },
    now: NOW,
  });
  assert.equal(r.probe.host.length, 60);
  assert.equal(r.probe.net.localIp, null);
  assert.equal(r.probe.net.gateway, null);
  assert.equal(r.probe.net.cidr, null);
  assert.deepEqual(r.probe.net.dns, ['1.1.1.1']);
  assert.deepEqual(r.probe.latency, { target: null, ms: null, loss: null });
  assert.equal(r.probe.intervalSec, 60);
  assert.deepEqual(applyProbeReport({ report: null, now: NOW }).devices, {});
});

// ---------------------------------------------------------------- outside scan of the dedi

const snap = {
  system: { info: { ip: '203.0.113.10' } },
  security: {
    firewall: { installed: true, active: true, allow: ['22/tcp'] },
    listening: [
      { proto: 'tcp', addr: '0.0.0.0', port: 22, proc: 'sshd' },
      { proto: 'tcp', addr: '0.0.0.0', port: 8000, proc: 'docker-proxy' },
      { proto: 'udp', addr: '0.0.0.0', port: 51820, proc: null },
      { proto: 'tcp', addr: '127.0.0.1', port: 5432, proc: 'postgres' },
    ],
  },
  docker: { containers: [] },
};

test('dediScanPlan lists public TCP ports and is due every 15 minutes', () => {
  assert.equal(dediScanPlan(null, {}, null, {}, NOW), null);
  const never = dediScanPlan(snap, {}, null, {}, NOW);
  assert.deepEqual(never, { host: '203.0.113.10', ports: [22, 8000], due: true });
  const recent = { dediScan: { t: NOW - 2 * MIN } };
  assert.equal(dediScanPlan(snap, {}, recent, {}, NOW).due, false);
  const old = { dediScan: { t: NOW - DEDI_SCAN_EVERY_MS - 1 } };
  assert.equal(dediScanPlan(snap, {}, old, {}, NOW).due, true);
});

test('dediScanPlan: "Scan now" waits out the minimum gap so fail2ban never bans home', () => {
  const last = NOW - 2 * MIN;
  const probe = { dediScan: { t: last } };
  assert.equal(dediScanPlan(snap, {}, probe, { scanAt: NOW - MIN }, NOW).due, false); // too soon
  const later = last + DEDI_SCAN_MIN_GAP_MS + 1;
  assert.equal(dediScanPlan(snap, {}, probe, { scanAt: NOW - MIN }, later).due, true);
  assert.equal(dediScanPlan(snap, {}, probe, { scanAt: last - MIN }, later).due, false); // request already served
});
