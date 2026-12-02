#!/usr/bin/env node
// Night Watch home probe. Runs on a computer at home that stays on, watches the home network
// and reports to the dashboard once a minute.
//
//   node probe.mjs                      run forever (the scheduled task does this)
//   node probe.mjs --check              send one quick report and say whether the dashboard took it
//   node probe.mjs --once               one full round (sweep, port check, report), then exit
//   node probe.mjs --once --dry-run     the same, but print the report instead of sending it
//   node probe.mjs --forget-home        forget which network is home (after a new router or a move)
//
// Config: --config <file>, else NW_PROBE_CONFIG, else %LOCALAPPDATA%\NightWatchProbe\config.json
// holding { "server": "https://…", "token": "nwp_…" }. NW_PROBE_SERVER and NW_PROBE_TOKEN override it.
//
// Between reports it also pings 1.1.1.1 once a second and sends those times (and sweep progress) every few seconds,
// so the dashboard's Live page can show them as they happen.
//
// What it sends: this PC's network settings and ping times, the devices that answer on the home network
// (IP, MAC, hostname), which risky ports those devices have open, and which of the dedi's ports answer
// from outside. Nothing else leaves this machine. On any other network (a laptop at a café) it sends nothing.
import { execFile, spawn } from 'node:child_process';
import dgram from 'node:dgram';
import { promises as dnsp, getServers } from 'node:dns';
import net from 'node:net';
import os from 'node:os';
import { appendFileSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArpWindows, parseIpNeigh, parseRouteWindows, parseIpRoute, parsePingStats, subnetHosts, cidr, ipToInt, isPrivateIp } from '../lib/parse.mjs';
import { RISKY_LAN_PORTS } from '../lib/findings.mjs';

export const VERSION = '1.1.0';
const WIN = process.platform === 'win32';
const SWEEP_EVERY_MS = 5 * 60_000;
const LAN_SCAN_EVERY_MS = 60 * 60_000;
const NAME_TTL_MS = 60 * 60_000;
const LATENCY_TARGET = '1.1.1.1';
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

// Reverse lookups go through libuv's thread pool, which fetch() also needs for DNS. Give it room.
process.env.UV_THREADPOOL_SIZE ??= '8';

const sleep = (ms) => new Promise((r) => setTimeout(r, Math.max(0, ms)));
const isIp = (s) => typeof s === 'string' && IPV4.test(s) && s.split('.').every((n) => Number(n) <= 255);

// ---------------- small pure helpers (unit-tested) ----------------

/** Run fn over items with at most n in flight; results keep the input order. */
export async function pool(items, n, fn) {
  const out = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i], i);
    }
  };
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, worker));
  return out;
}

export function inSubnet(ip, base, netmask) {
  const m = ipToInt(netmask);
  return ((ipToInt(ip) & m) >>> 0) === ((ipToInt(base) & m) >>> 0);
}

/** "phone.lan." -> "phone". Drops the suffixes home routers add; null for empty or IP-looking names. */
export function cleanHostname(name, ip) {
  if (typeof name !== 'string') return null;
  // Docker Desktop writes host.docker.internal and friends into the hosts file, pointing at whatever IP
  // this PC had when Docker started. They are not names of the device at that address.
  if (/\.docker\.internal\.?$|^kubernetes\.docker\b/i.test(name.trim())) return null;
  const n = name
    .trim()
    .replace(/\.$/, '')
    .replace(/\.(lan|home|local|localdomain|home\.arpa|domain|router|internal|fritz\.box)$/i, '');
  if (!n || n === ip || IPV4.test(n) || /[\u0000-\u001f]/.test(n)) return null;
  return n.slice(0, 80);
}

/** One entry of dns.getServers() -> bare address ("[::1]:53" -> "::1", "1.1.1.1:53" -> "1.1.1.1"). */
export function dnsHost(s) {
  if (s.startsWith('[')) return s.slice(1, s.indexOf(']'));
  return s.split(':').length === 2 ? s.split(':')[0] : s;
}

/**
 * One line of continuous ping output -> the round trip in ms, null for a lost packet, undefined for any other line.
 * Windows: "Reply from 1.1.1.1: bytes=32 time=17ms TTL=57"; Linux: "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=17.3 ms".
 */
export function parsePingLine(line) {
  const m = /[=<]\s*(\d+(?:[.,]\d+)?)\s*ms\b/i.exec(line);
  if (m && /\bttl[=\s]/i.test(line)) return Number(m[1].replace(',', '.'));
  if (/timed out|unreachable|no answer yet|general failure|transmit failed/i.test(line)) return null;
  return undefined;
}

/** null when the dashboard address is fine, else what's wrong with it. */
export function checkServerUrl(s) {
  let u;
  try {
    u = new URL(s);
  } catch {
    return `"${s}" is not a web address.`;
  }
  if (u.protocol === 'https:') return null;
  if (u.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)) return null;
  return 'The dashboard address must start with https:// (plain http:// is only allowed for localhost).';
}

export function defaultConfigPath(env = process.env) {
  return WIN
    ? join(env.LOCALAPPDATA || join(os.homedir(), 'AppData', 'Local'), 'NightWatchProbe', 'config.json')
    : join(env.XDG_CONFIG_HOME || join(os.homedir(), '.config'), 'nightwatch-probe', 'config.json');
}

export function loadConfig(argv = [], env = process.env) {
  const i = argv.indexOf('--config');
  const file = resolve(i >= 0 && argv[i + 1] ? argv[i + 1] : env.NW_PROBE_CONFIG || defaultConfigPath(env));
  let cfg = {};
  try {
    cfg = JSON.parse(readFileSync(file, 'utf8').replace(/^﻿/, ''));
  } catch (e) {
    if (e.code !== 'ENOENT') throw new Error(`Can't read ${file}: ${e.message}`);
  }
  return {
    file,
    dir: dirname(file),
    server: String(env.NW_PROBE_SERVER || cfg.server || '').replace(/\/+$/, ''),
    token: String(env.NW_PROBE_TOKEN || cfg.token || '').trim(),
  };
}

/**
 * Is this the home network? The first network the probe sweeps becomes home. A different router MAC on the
 * same subnet and gateway address still counts as home, so a swapped (or spoofed) router shows up as a finding
 * on the dashboard instead of the probe going quiet.
 */
export function sameNetwork(home, n) {
  if (!home) return true;
  return home.cidr === n.cidr && home.gateway === n.gateway;
}

// ---------------- the machine's view of the network ----------------

function sh(cmd, args, timeout = 10_000) {
  return new Promise((done) => {
    execFile(cmd, args, { timeout, windowsHide: true, maxBuffer: 4 * 1024 * 1024 }, (_err, stdout) => done(String(stdout ?? '')));
  });
}

export async function netInfo() {
  const route = WIN ? parseRouteWindows(await sh('route', ['print', '-4', '0.0.0.0'])) : parseIpRoute(await sh('ip', ['-4', 'route', 'show', 'default']));
  const nics = Object.entries(os.networkInterfaces()).flatMap(([name, xs]) => (xs ?? []).filter((x) => x.family === 'IPv4' || x.family === 4).map((x) => ({ name, ...x })));
  const nic =
    nics.find((x) => route?.localIp && x.address === route.localIp) ??
    nics.find((x) => route?.iface && x.name === route.iface) ??
    nics.find((x) => !x.internal && isPrivateIp(x.address) && !x.address.startsWith('169.254.'));
  const localIp = nic?.address ?? route?.localIp ?? null;
  const netmask = nic?.netmask ?? null;
  return {
    localIp,
    gateway: route?.gateway ?? null,
    netmask,
    cidr: localIp && netmask ? cidr(localIp, netmask) : null,
    dns: getServers().map(dnsHost).slice(0, 8),
    iface: nic?.name ?? route?.iface ?? null,
    mac: nic?.mac && nic.mac !== '00:00:00:00:00:00' ? nic.mac : null,
  };
}

export async function ping(target, count = 3) {
  const args = WIN ? ['-n', String(count), '-w', '1000', target] : ['-n', '-c', String(count), '-W', '1', target];
  return parsePingStats(await sh('ping', args, count * 1500 + 3000), count);
}

/** 'open' when something accepted the connection, 'closed' when refused, 'timeout' when nothing answered. */
export function tcpProbe(host, port, timeout = 1500) {
  return new Promise((done) => {
    const s = net.connect({ host, port });
    const timer = setTimeout(() => finish('timeout'), timeout);
    function finish(r) {
      clearTimeout(timer);
      s.destroy();
      done(r);
    }
    s.once('connect', () => finish('open'));
    s.once('error', (e) => finish(e.code === 'ECONNREFUSED' ? 'closed' : 'timeout'));
  });
}

const names = new Map(); // "ip|mac" -> { name, at }
const resolver = new dnsp.Resolver({ timeout: 1500, tries: 1 });
const withTimeout = (p, ms) => Promise.race([p, sleep(ms).then(() => null)]);

/** The router's DNS usually knows DHCP names; Windows can also ask NetBIOS and LLMNR. Cached for an hour. */
async function nameOf(ip, mac) {
  const key = `${ip}|${mac}`;
  const hit = names.get(key);
  if (hit && Date.now() - hit.at < NAME_TTL_MS) return hit.name;
  let name = null;
  try {
    name = cleanHostname((await resolver.reverse(ip))[0], ip);
  } catch {}
  if (!name && WIN) name = cleanHostname(await withTimeout(dnsp.lookupService(ip, 0).then((r) => r.hostname, () => null), 4000), ip);
  names.set(key, { name, at: Date.now() });
  return name;
}

/** Nudge every address on the subnet so the OS has to ARP for it, then read the neighbor table. */
export async function sweep(n, progress = () => {}) {
  const hosts = subnetHosts(n.localIp, n.netmask, 1024).filter((ip) => ip !== n.localIp);
  const sock = dgram.createSocket('udp4');
  sock.on('error', () => {});
  await new Promise((r) => sock.bind(0, n.localIp, r));
  const one = Buffer.from([0]);
  progress({ phase: 'nudge', done: 0, total: hosts.length });
  for (let i = 0; i < hosts.length; i++) {
    sock.send(one, 9, hosts[i], () => {}); // port 9 is "discard"; the packet itself doesn't matter, the ARP does
    if (i % 64 === 63) {
      progress({ phase: 'nudge', done: i + 1, total: hosts.length });
      await sleep(30);
    }
  }
  progress({ phase: 'listen', done: hosts.length, total: hosts.length });
  await sleep(2500);
  sock.close();

  const table = WIN ? parseArpWindows(await sh('arp', ['-a'])) : parseIpNeigh(await sh('ip', ['-4', 'neigh', 'show']));
  const seen = new Map();
  for (const e of table) {
    if (WIN ? e.iface !== n.localIp : n.iface && e.iface !== n.iface) continue;
    if (e.ip === n.localIp || !inSubnet(e.ip, n.localIp, n.netmask)) continue;
    seen.set(e.ip, { ip: e.ip, mac: e.mac });
  }
  if (n.mac) seen.set(n.localIp, { ip: n.localIp, mac: n.mac, hostname: os.hostname() });
  const devices = [...seen.values()];
  const unnamed = devices.filter((d) => !d.hostname);
  let named = 0;
  progress({ phase: 'names', done: 0, total: unnamed.length, answered: devices.length });
  await pool(unnamed, 4, async (d) => {
    const name = await nameOf(d.ip, d.mac);
    if (name) d.hostname = name;
    progress({ phase: 'names', done: ++named, total: unnamed.length, answered: devices.length });
  });
  return devices;
}

/** Which of the risky ports each device has open. Skips this PC: a local connection gets past its own firewall. */
export async function lanScan(devices, n, progress = () => {}) {
  const ports = Object.keys(RISKY_LAN_PORTS).map(Number);
  const targets = devices.filter((d) => d.ip !== n.localIp);
  const jobs = targets.flatMap((d) => ports.map((port) => ({ ip: d.ip, port })));
  let done = 0;
  progress({ phase: 'scan', done: 0, total: jobs.length, devices: targets.length });
  const res = await pool(jobs, 48, async (j) => {
    const r = await tcpProbe(j.ip, j.port, 1200);
    if (++done % 16 === 0 || done === jobs.length) progress({ phase: 'scan', done, total: jobs.length, devices: targets.length });
    return r;
  });
  const results = Object.fromEntries(targets.map((d) => [d.ip, []]));
  jobs.forEach((j, i) => res[i] === 'open' && results[j.ip].push(j.port));
  return results;
}

/** Which of the dedi's listening ports answer from the internet. Only ever a public address the dashboard names. */
export async function dediScan(plan) {
  if (!isIp(plan?.host) || isPrivateIp(plan.host)) return null;
  const ports = [...new Set((plan.ports ?? []).filter((p) => Number.isInteger(p) && p > 0 && p < 65536))].slice(0, 64);
  const res = await pool(ports, 8, (p) => tcpProbe(plan.host, p, 3000));
  return { host: plan.host, open: ports.filter((_, i) => res[i] === 'open'), closed: ports.filter((_, i) => res[i] !== 'open') };
}

// ---------------- reporting ----------------

let logFile = null;
let echo = true;
function log(msg) {
  const line = `${new Date().toISOString()} ${msg}`;
  if (echo) console.log(line);
  if (!logFile) return;
  try {
    if ((statSync(logFile, { throwIfNoEntry: false })?.size ?? 0) > 512 * 1024) renameSync(logFile, `${logFile}.1`);
    appendFileSync(logFile, `${line}\n`);
  } catch {}
}

const osName = () => String(os.version?.() || os.type()).slice(0, 40) + ` (${os.release()})`;

async function baseReport(n, st) {
  const [lat, gw] = await Promise.all([ping(LATENCY_TARGET, 3), n.gateway ? ping(n.gateway, 3) : null]);
  return {
    version: VERSION,
    host: os.hostname(),
    os: osName(),
    intervalSec: st.interval,
    self: { ip: n.localIp, mac: n.mac },
    net: { localIp: n.localIp, gateway: n.gateway, netmask: n.netmask, cidr: n.cidr, dns: n.dns, iface: n.iface },
    latency: { target: LATENCY_TARGET, ...lat },
    gateway: gw,
  };
}

async function post(cfg, report, path = '/api/probe', timeoutMs = 20_000) {
  try {
    const res = await fetch(`${cfg.server}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${cfg.token}`, 'user-agent': `nightwatch-probe/${VERSION}` },
      body: JSON.stringify(report),
      signal: AbortSignal.timeout(timeoutMs),
    });
    let body = null;
    try {
      body = await res.json();
    } catch {}
    return { status: res.status, body };
  } catch (e) {
    return { status: 0, error: e.cause?.code ?? e.name ?? e.message };
  }
}

function explain(r, cfg) {
  if (r.status === 401) return 'The dashboard rejected the token. Make a new one in Settings > Home probe and run the installer again.';
  if (r.status === 429) return `The dashboard is refusing this PC for a while after too many bad tokens (try again in ${r.body?.retryAfterS ?? '?'} s).`;
  if (r.status === 0) return `Couldn't reach ${cfg.server} (${r.error}).`;
  return `The dashboard answered ${r.status}${r.body?.error ? `: ${r.body.error}` : ''}.`;
}

function readHome(cfg) {
  try {
    return JSON.parse(readFileSync(join(cfg.dir, 'home.json'), 'utf8'));
  } catch {
    return null;
  }
}

function saveHome(cfg, n) {
  try {
    mkdirSync(cfg.dir, { recursive: true });
    writeFileSync(join(cfg.dir, 'home.json'), JSON.stringify({ cidr: n.cidr, gateway: n.gateway, since: new Date().toISOString() }, null, 2));
  } catch (e) {
    log(`Couldn't save home.json: ${e.message}`);
  }
}

/** One round: build a report (sweeping and scanning when due), send it, follow up with the dedi scan if asked. */
async function round(cfg, st, { full = false, dry = false, learn = false } = {}) {
  const t = Date.now();
  const n = await netInfo();
  if (!n.localIp || !n.netmask) {
    st.atHome = false;
    log('No network connection; skipping this round.');
    return null;
  }
  st.atHome = sameNetwork(st.home, n);
  if (!st.atHome) {
    if (st.awayLogged !== n.cidr) log(`Not on the home network (${n.cidr} via ${n.gateway}, home is ${st.home.cidr} via ${st.home.gateway}); sending nothing until it's back.`);
    st.awayLogged = n.cidr;
    return null;
  }
  st.awayLogged = null;
  const report = await baseReport(n, st);
  if (full || t - st.sweepAt >= SWEEP_EVERY_MS) {
    st.job = { kind: 'sweep', start: Date.now(), cidr: n.cidr, phase: 'nudge', done: 0, total: 0 };
    report.sweep = { devices: await sweep(n, (p) => Object.assign(st.job, p)) };
    st.job.end = Date.now();
    st.devices = report.sweep.devices;
    st.sweepAt = t;
    if (!st.home && learn) {
      st.home = { cidr: n.cidr, gateway: n.gateway };
      saveHome(cfg, n);
    }
  }
  if (st.devices && (full || t - st.lanAt >= LAN_SCAN_EVERY_MS)) {
    st.job = { kind: 'lanscan', start: Date.now(), phase: 'scan', done: 0, total: 0 };
    st.lan = { results: await lanScan(st.devices, n, (p) => Object.assign(st.job, p)), sent: false };
    st.job.end = Date.now();
    st.lanAt = t;
  }
  if (st.lan && !st.lan.sent) report.lanScan = { results: st.lan.results };
  if (st.dedi) report.dediScan = st.dedi;
  if (dry) return { report };

  const r = await post(cfg, report);
  if (r.status !== 200) {
    // Say it once, then every half hour while it keeps failing.
    if (!st.failing || Date.now() - st.failLoggedAt > 30 * 60_000) {
      log(explain(r, cfg));
      st.failLoggedAt = Date.now();
    }
    st.failing = true;
    if (r.status === 401) st.pausedUntil = Date.now() + 10 * 60_000;
    if (r.status === 429) st.pausedUntil = Date.now() + (Number(r.body?.retryAfterS) || 600) * 1000;
    return { report, r };
  }
  if (st.lan) st.lan.sent = true;
  st.dedi = null;
  if (st.failing) log('Reporting again.');
  st.failing = false;
  const iv = Number(r.body?.intervalSec);
  if (iv >= 10 && iv <= 3600) st.interval = iv;

  // The dashboard asks for the outside scan of the dedi every so often; send it straight away.
  if (r.body?.scan?.due) {
    st.dedi = await dediScan(r.body.scan);
    if (st.dedi) {
      const follow = await post(cfg, { ...(await baseReport(n, st)), dediScan: st.dedi });
      if (follow.status === 200) st.dedi = null;
      else log(explain(follow, cfg));
      return { report, r, dedi: st.dedi ?? 'sent', follow };
    }
  }
  return { report, r };
}

function newState(cfg) {
  return { sweepAt: 0, lanAt: 0, devices: null, lan: null, dedi: null, interval: 60, pausedUntil: 0, failing: false, failLoggedAt: 0, home: readHome(cfg), awayLogged: null, atHome: false, job: null, pings: [], pulseSec: 5, pulseAt: 0, pulsePauseUntil: 0 };
}

// ---------------- live: per-second pings and progress ----------------

/** Ping the latency target once a second for as long as the probe runs; each answer (or loss) lands in buf. */
function startPinger(target, buf) {
  let child = null;
  let stopped = false;
  const run = () => {
    const args = WIN ? ['-t', '-w', '1000', target] : ['-n', '-O', '-i', '1', '-W', '1', target];
    child = spawn('ping', args, { windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] });
    let rest = '';
    child.stdout.setEncoding('latin1');
    child.stdout.on('data', (c) => {
      rest += c;
      const lines = rest.split(/\r?\n/);
      rest = lines.pop();
      for (const l of lines) {
        const ms = parsePingLine(l);
        if (ms === undefined) continue;
        buf.push({ t: Date.now(), ms });
        if (buf.length > 300) buf.splice(0, buf.length - 300);
      }
    });
    child.on('error', () => {});
    child.on('exit', () => {
      child = null;
      if (!stopped) setTimeout(run, 5000).unref();
    });
  };
  run();
  const stop = () => {
    stopped = true;
    child?.kill();
  };
  process.on('exit', stop);
  return stop;
}

/**
 * Every second: send what is new while a sweep or port check runs, otherwise every few seconds (the dashboard says
 * how often: faster while someone is watching). Only from the home network, like everything else.
 */
async function pulseLoop(cfg, st) {
  for (;;) {
    await sleep(1000);
    const now = Date.now();
    if (!st.atHome || now < st.pausedUntil || now < st.pulsePauseUntil) {
      if (!st.atHome) st.pings.length = 0;
      continue;
    }
    if (!st.job && now - st.pulseAt < st.pulseSec * 1000) continue;
    const samples = st.pings.splice(0);
    const job = st.job ? { ...st.job } : null;
    if (st.job?.end) st.job = null;
    st.pulseAt = now;
    const r = await post(cfg, { v: 1, samples, job }, '/api/probe/pulse', 8000);
    if (r.status === 200) {
      const sec = Number(r.body?.pulseSec);
      if (sec >= 1 && sec <= 300) st.pulseSec = sec;
      continue;
    }
    st.pings.unshift(...samples.slice(-120));
    // 404 means a dashboard from before the Live page; 401 and 429 the report loop already explains.
    st.pulsePauseUntil = now + (r.status === 404 ? 30 * 60_000 : r.status === 401 || r.status === 429 ? 10 * 60_000 : 30_000);
  }
}

async function forever(cfg) {
  echo = Boolean(process.stdout.isTTY);
  try {
    mkdirSync(cfg.dir, { recursive: true });
    logFile = join(cfg.dir, 'probe.log');
  } catch {}
  log(`Night Watch probe ${VERSION} started; reporting to ${cfg.server}`);
  const st = newState(cfg);
  startPinger(LATENCY_TARGET, st.pings);
  pulseLoop(cfg, st).catch((e) => log(`Live updates stopped: ${e.stack ?? e.message}`));
  for (;;) {
    const started = Date.now();
    if (started >= st.pausedUntil) {
      try {
        await round(cfg, st, { learn: true });
      } catch (e) {
        log(`Round failed: ${e.stack ?? e.message}`);
      }
    }
    await sleep(Math.max(5_000, st.interval * 1000 - (Date.now() - started), st.pausedUntil - Date.now()));
  }
}

async function check(cfg) {
  const st = newState(cfg);
  const n = await netInfo();
  const r = await post(cfg, await baseReport(n, st));
  if (r.status === 200) {
    console.log(`OK: the dashboard accepted a report from ${os.hostname()} (network ${n.cidr ?? 'unknown'}, router ${n.gateway ?? 'unknown'}).`);
    return 0;
  }
  console.error(explain(r, cfg));
  return 1;
}

async function once(cfg, dry) {
  const st = newState(cfg);
  st.home = null; // a one-off round always looks, wherever it is
  const out = await round(cfg, st, { full: true, dry });
  if (!out) return 1;
  if (dry) {
    console.log(JSON.stringify(out.report, null, 2));
    return 0;
  }
  const open = Object.values(out.report.lanScan?.results ?? {}).reduce((a, xs) => a + xs.length, 0);
  console.log(`Devices found: ${out.report.sweep?.devices.length ?? 0}. Risky ports open on the network: ${open}.`);
  console.log(out.r.status === 200 ? 'Report sent.' : explain(out.r, cfg));
  if (out.dedi) console.log(out.dedi === 'sent' ? 'Outside scan of the dedi sent.' : 'Outside scan of the dedi ran but did not send.');
  return out.r.status === 200 ? 0 : 1;
}

export async function main(argv) {
  const flags = new Set(argv.filter((a) => a.startsWith('--')));
  const cfg = loadConfig(argv);
  if (flags.has('--forget-home')) {
    rmSync(join(cfg.dir, 'home.json'), { force: true });
    console.log('Forgot the home network. The next sweep will make the current network home.');
    return 0;
  }
  const dry = flags.has('--dry-run');
  if (!dry) {
    if (!cfg.server || !cfg.token) {
      console.error(`No dashboard address or token in ${cfg.file}. Run install-probe.ps1, or set NW_PROBE_SERVER and NW_PROBE_TOKEN.`);
      return 2;
    }
    const bad = checkServerUrl(cfg.server);
    if (bad) {
      console.error(bad);
      return 2;
    }
  }
  if (flags.has('--check')) return check(cfg);
  if (flags.has('--once')) return once(cfg, dry);
  process.on('unhandledRejection', (e) => log(`Unhandled: ${e?.stack ?? e}`));
  return forever(cfg);
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url).toLowerCase() === resolve(process.argv[1]).toLowerCase();
if (isMain) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code ?? 0),
    (e) => {
      log(`Probe stopped: ${e.stack ?? e.message}`);
      process.exit(1);
    },
  );
}
