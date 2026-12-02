// Fake activity for the local preview's Live page (never deployed). It feeds the real code paths: a fake /proc that
// the hub samples, collector and watcher lines in DASH_DATA/live/, and probe pulses and check-ins through the hub.
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { appendLive } from '../lib/livelog.mjs';

const rnd = (a, b) => a + Math.random() * (b - a);
const pick = (xs) => xs[Math.floor(Math.random() * xs.length)];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const IPS = ['203.0.113.7', '198.51.100.23', '192.0.2.44', '203.0.113.150', '198.51.100.91'];
const USERS = ['root', 'root', 'admin', 'ubuntu', 'test', 'oracle', 'postgres', 'git', 'deploy'];
const SITES = [['site-a', 'example-shop.test', 380], ['site-b', 'example-app.test', 290], ['site-c', 'example-blog.test', 610], ['site-d', 'example-api.test', 1150]];

export function startDevLive(app, { data, proc }) {
  const P = app.paths;
  mkdirSync(join(proc, 'net'), { recursive: true });
  mkdirSync(P.live, { recursive: true });
  const watch = (r) => appendLive(P.liveWatch, { t: Date.now(), ...r });
  const coll = (r) => appendLive(P.liveCollector, { t: Date.now(), ...r });
  writeFileSync(P.liveWatchState, JSON.stringify({ t: Date.now(), f2b: { installed: true, active: true, jail: 'sshd', bantime: 600, maxretry: 5, findtime: 600, bans: [] } }));

  // /proc: counters that grow like a busy 16-core box
  const cpu = { user: 1e6, idle: 9e6 };
  const net = { rx: 5e11, tx: 1e11 };
  let busy = 0;
  let memKb = 27e6;
  const writeProc = () => {
    const load = rnd(5, 12) + busy * 25;
    cpu.user += load * 16;
    cpu.idle += (100 - load) * 16;
    net.rx += rnd(2, 6) * 125_000 + (Math.random() < 0.05 ? rnd(4, 12) * 125_000 : 0);
    net.tx += rnd(0.4, 1.4) * 125_000;
    memKb = Math.max(25e6, Math.min(30e6, memKb + rnd(-5e4, 5e4) + busy * 3e4));
    writeFileSync(join(proc, 'stat'), `cpu  ${Math.round(cpu.user)} 0 ${Math.round(cpu.user / 4)} ${Math.round(cpu.idle)} 0 0 0 0 0 0\n`);
    writeFileSync(join(proc, 'meminfo'), `MemTotal:       65843200 kB\nMemFree:         1000000 kB\nMemAvailable:   ${Math.round(65843200 - memKb)} kB\n`);
    writeFileSync(join(proc, 'net', 'dev'), `Inter-|   Receive\n face |bytes\n  eth0: ${Math.round(net.rx)} 0 0 0 0 0 0 0 ${Math.round(net.tx)} 0 0 0 0 0 0 0\n    lo: 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n`);
    writeFileSync(join(proc, 'loadavg'), `${(0.9 + busy * 2 + rnd(0, 0.3)).toFixed(2)} 1.10 1.05 2/900 12345\n`);
  };
  writeProc();

  let no = 1440;
  const attempts = new Map();
  const banned = new Map();
  const timers = [
    setInterval(writeProc, 1000),
    // SSH noise, sometimes a ban
    setInterval(() => {
      if (Math.random() > 0.15) return;
      const ip = pick(IPS);
      if ((banned.get(ip) ?? 0) > Date.now()) return; // fail2ban would drop it
      const n = (attempts.get(ip) ?? 0) + 1;
      attempts.set(ip, n);
      watch({ k: 'ssh', kind: 'fail', user: pick(USERS), ip });
      if (n >= 5) {
        attempts.delete(ip);
        banned.set(ip, Date.now() + 600_000);
        setTimeout(() => watch({ k: 'ban', jail: 'sshd', ip }), 300);
      }
    }, 1000),
    // a flaky container
    setInterval(() => {
      const t = Date.now();
      watch({ k: 'ctr', act: 'die', name: 'shop-api-x1', label: 'example-shop · api', code: 1, t });
      setTimeout(() => watch({ k: 'ctr', act: 'start', name: 'shop-api-x1', label: 'example-shop · api' }), 1500);
    }, 70_000),
    // probe: a ping a second, sent every 5 s; a check-in a minute
    setInterval(() => {
      const now = Date.now();
      app.live.probePulse({ samples: Array.from({ length: 5 }, (_, i) => ({ t: now - (4 - i) * 1000, ms: Math.random() < 0.02 ? null : Math.round(rnd(14, 24) * 10) / 10 })) });
    }, 5000),
    setInterval(() => {
      app.live.probeCheckin({ report: {}, result: { probe: { intervalSec: 60, latency: { ms: rnd(15, 22), loss: 0 }, sweepAt: Date.now() - 120_000, publicIp: '198.51.100.1' }, devices: {}, activity: [] } });
    }, 60_000),
  ];

  // collector run every minute, at :02, with steps that take a few seconds
  const run = async () => {
    no++;
    const t0 = Date.now();
    busy = 1;
    await coll({ type: 'run', phase: 'start', no, est: 4200, steps: [{ k: 'system', label: 'System stats', d: 'CPU, memory, disk, network' }, { k: 'docker', label: 'Docker', d: '81 containers' }, { k: 'security', label: 'Security', d: 'accounts, sshd, ports, firewall, updates, SSH log' }, { k: 'sites', label: 'Client sites', d: 'from the site monitor' }, { k: 'findings', label: 'Findings', d: 'compare, push if new' }] });
    const steps = {};
    let from = t0; // the first three steps run side by side from the start, the rest one after another
    const step = async (k, wait) => {
      await sleep(wait);
      steps[k] = Date.now() - (['system', 'docker', 'security'].includes(k) ? t0 : from);
      from = Date.now();
      await coll({ type: 'step', no, k, ms: steps[k] });
    };
    await step('system', 30);
    await step('docker', 400);
    await step('security', 2400);
    await step('sites', 120);
    await step('findings', 90);
    busy = 0;
    await coll({ type: 'run', phase: 'end', no, ms: Date.now() - t0, steps, sum: { sys: { cpu: 9.4, mem: 41.2, disk: 63, load: 1.18 }, docker: { n: 81, running: 80, bad: ['example-shop · api'], badN: 1 }, security: { listening: 38, accounts: 3, keys: 4, ufw: true, fail2ban: true, sshFails: 6 }, updates: { total: 66, security: 41 }, sites: { n: 4, up: 4 }, findings: { open: 5, pushed: 0 }, errors: [] } });
  };
  const sites = async () => {
    await watch({ k: 'sites', phase: 'start', n: SITES.length });
    let up = 0;
    let slow = null;
    const rows = [];
    for (const [i, [s, name, ms0]] of SITES.entries()) {
      await sleep(rnd(300, 900));
      const ms = Math.round(ms0 * rnd(0.85, 1.2));
      up++;
      if (!slow || ms > slow.ms) slow = { name, ms };
      rows.push({ name, ok: true, ms });
      await watch({ k: 'site', s, name, ok: true, ms, done: i + 1, n: SITES.length });
    }
    await watch({ k: 'sites', phase: 'end', n: SITES.length, up, slow, rows });
  };
  const every = (ms, offset, fn) => {
    const next = () => ms - ((Date.now() - offset) % ms);
    const loop = () => {
      fn().catch(() => {});
      timers.push(setTimeout(loop, next()));
    };
    timers.push(setTimeout(loop, next()));
  };
  every(60_000, 2000, run);
  every(300_000, 3000, sites);
  setTimeout(() => run().catch(() => {}), 1500);
  setTimeout(() => sites().catch(() => {}), 8000);
  console.log(`[dev] fake live feed on: /proc from ${proc}, events into ${P.live}`);
  return () => timers.forEach((t) => clearInterval(t));
}
