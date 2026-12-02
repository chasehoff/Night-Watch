// The Live page's engine. Samples the host once a second, follows the collector's and the watcher's live files,
// takes per-second ping samples from the home probe, keeps the last ten minutes in memory, and streams it all to
// signed-in browsers over Server-Sent Events: `hello` (everything) on connect, then `tick` every second, `ev` for
// each new event and `state` when the dashboard's data changed and the page should fetch /api/state again.
import { readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { Tailer } from '../lib/livelog.mjs';
import { parseProcStat, cpuPct, parseMeminfo, parseNetDev, parseLoadavg } from '../lib/parse.mjs';

const RING_MS = 600_000; // ten minutes of samples
const MAX_EVENTS = 600;
const HELLO_EVENTS = 300;
const BACKFILL_MS = 15 * 60_000;
const MAX_CLIENTS = 12;
const MAX_PER_SESSION = 4;
const RESTART_HOLD_MS = 20_000; // a crash followed by a start this soon is one "restarted" event
const SSH_WINDOW_MS = 10 * 60_000;
const JOB_TIMEOUT_MS = { collector: 3 * 60_000, sites: 3 * 60_000, scan: 3 * 60_000, sweep: 30_000, lanscan: 30_000 };
const ONLINE_MS = 15 * 60_000;

const r2 = (v) => (v == null || !Number.isFinite(v) ? null : Math.round(v * 100) / 100);
const fmtNum = (n) => Number(n).toLocaleString('en-US');
const secs = (ms) => (ms == null ? '?' : ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(1)} s`);
const dur = (s) => (s == null ? '?' : s < 0 ? 'good' : s >= 86400 ? `${Math.round(s / 86400)} d` : s >= 3600 ? `${Math.round(s / 3600)} h` : s >= 60 ? `${Math.round(s / 60)} min` : `${s} s`);
const plural = (n, one, many = `${one}s`) => `${fmtNum(n)} ${n === 1 ? one : many}`;
const str = (s, max = 120) => (typeof s === 'string' ? s.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, max) : '');
const int = (n, lo = 0, hi = 1e6) => (Number.isInteger(n) && n >= lo && n <= hi ? n : null);
const localDay = (t) => new Date(t).toDateString();

const AREA_SRC = { Home: 'home', Dashboard: 'you', Dedi: 'dedi', Docker: 'dedi', Security: 'security', Sites: 'sites' };
const KIND_BADGE = { crit: ['crit', 'Problem'], serious: ['serious', 'Problem'], warn: ['warn', 'Check'], good: ['good', 'Good'] };

/** A dashboard activity entry (collector or web server) -> a Live event. */
export function activityEvent(a) {
  const badge = KIND_BADGE[a.kind] ?? null;
  return { t: a.t, src: AREA_SRC[a.area] ?? 'dedi', text: str(a.title, 160), meta: str(a.detail, 200), badge, chg: Boolean(badge), quiet: !badge };
}

/** When each recurring job runs next. Pure, so it can be tested with a fixed clock. */
export function schedule({ now, jobs = new Map(), probe = null, homeScanAt = null, digestAt = [7, 30] }) {
  const after = (ms, from = now) => Math.floor(from / ms) * ms + ms; // next boundary strictly after `from`
  const out = [];
  out.push({ k: 'collector', name: 'Dedi collector', icon: 'server', label: 'every minute', every: 60_000, next: after(60_000), running: jobs.has('collector') });
  const every = (probe?.every ?? 60) * 1000;
  const late = Boolean(probe?.at) && now - probe.at > every * 3;
  const nextReport = probe?.at && !late ? Math.max(probe.at + every, now) : null;
  if (probe?.at) {
    out.push({ k: 'probe', name: 'Home probe check-in', icon: 'house-wifi', label: late ? 'late: no report lately' : every === 60_000 ? 'every minute' : `every ${every / 1000} s`, every, next: nextReport, late, running: false });
  } else {
    out.push({ k: 'probe', name: 'Home probe check-in', icon: 'house-wifi', label: 'not set up yet', every: 60_000, next: null, running: false });
  }
  out.push({ k: 'sites', name: 'Client site checks', icon: 'globe', label: 'every 5 min', every: 300_000, next: after(300_000), running: jobs.has('sites') });
  // The probe sweeps in the first report round after five minutes have passed.
  let sweepNext = null;
  if (nextReport != null) {
    const due = (probe.sweepAt ?? 0) + 300_000;
    sweepNext = nextReport >= due ? nextReport : nextReport + Math.ceil((due - nextReport) / every) * every;
  }
  out.push({ k: 'sweep', name: 'Home network sweep', icon: 'radio-tower', label: !probe?.at ? 'needs the home probe' : late ? 'waits for the home probe' : 'every 5 min, by the home probe', every: 300_000, next: sweepNext, running: jobs.has('sweep') });
  const scanNext = probe?.publicIp ? Math.max(homeScanAt ? after(60_000, homeScanAt + 900_000 - 1) : after(60_000), after(60_000)) : null;
  out.push({ k: 'scan', name: 'Home port scan', icon: 'scan-line', label: probe?.publicIp ? 'every 15 min, from the dedi' : 'needs the home probe', every: 900_000, next: scanNext, running: jobs.has('scan') });
  const d = new Date(now);
  d.setHours(digestAt[0], digestAt[1], 0, 0);
  if (d.getTime() <= now) d.setDate(d.getDate() + 1);
  out.push({ k: 'digest', name: 'Daily digest', icon: 'send', label: `daily at ${String(digestAt[0]).padStart(2, '0')}:${String(digestAt[1]).padStart(2, '0')}`, every: 86_400_000, next: d.getTime(), running: false });
  return out;
}

export class LiveHub {
  constructor({ paths, now = Date.now, log = console, sessions = null, headers = {}, readSnapshot = async () => null, readProbe = async () => null, digestAt } = {}) {
    this.P = paths;
    this.now = now;
    this.log = log;
    this.sessions = sessions;
    this.headers = headers;
    this.readSnapshot = readSnapshot;
    this.readProbe = readProbe;
    this.digestAt = digestAt ?? [7, 30];
    this.samples = [];
    this.pings = [];
    this.events = [];
    this.seq = 0;
    this.jobs = new Map();
    this.runs = [];
    this.fails = [];
    this.bans = [];
    this.counted = new Map(); // ip -> when fail2ban last banned or unbanned it; tries count from there
    this.f2b = { installed: null };
    this.dies = new Map();
    this.restarts = new Map();
    this.health = new Map();
    this.siteRows = [];
    this.lastLogin = null;
    this.probe = null;
    this.snap = null;
    this.watchStateKey = null;
    this.prev = null;
    this.clients = new Set();
    this.timers = [];
    this.backfilling = false;
    this.lastRunMs = null;
    this.lastScanMs = null;
  }

  // ---------------- lifecycle ----------------

  async start({ timers = true } = {}) {
    this.tails = [
      new Tailer(this.P.liveCollector, { backfillBytes: 256 * 1024, onLine: (l) => this.line('collector', l) }),
      new Tailer(this.P.liveWatch, { backfillBytes: 512 * 1024, onLine: (l) => this.line('watch', l) }),
    ];
    await this.refresh(true);
    this.backfilling = true;
    try {
      await this.pollFiles();
    } finally {
      this.backfilling = false;
    }
    this.events.sort((a, b) => a.t - b.t || a.id - b.id);
    const now = this.now();
    for (const [k, j] of this.jobs) if (now - j.start > JOB_TIMEOUT_MS[k]) this.jobs.delete(k);
    this.flushDies(now);
    if (!timers) return this;
    this.timers.push(setInterval(() => this.pollFiles().catch(() => {}), 500));
    const loop = () => {
      this.tick().catch((e) => this.log.error?.(`[live] ${e.message}`));
      this.tickTimer = setTimeout(loop, 1000 - (Date.now() % 1000) + 15);
    };
    this.tickTimer = setTimeout(loop, 1000 - (Date.now() % 1000) + 15);
    for (const t of this.timers) t.unref?.();
    this.tickTimer.unref?.();
    return this;
  }

  stop() {
    for (const t of this.timers) clearInterval(t);
    clearTimeout(this.tickTimer);
    this.timers = [];
    for (const c of this.clients) c.res.end();
    this.clients.clear();
  }

  async pollFiles() {
    for (const t of this.tails ?? []) await t.poll().catch(() => {});
  }

  /** Re-read the slow-changing inputs: the collector's snapshot, the probe status and the watcher's fail2ban state. */
  async refresh(first = false) {
    this.snap = (await this.readSnapshot().catch(() => null)) ?? this.snap;
    if (first) {
      const p = await this.readProbe().catch(() => null);
      if (p?.receivedAt) this.probe = { at: p.receivedAt, every: p.intervalSec ?? 60, sweepAt: p.sweepAt ?? null, publicIp: p.publicIp ?? null };
    }
    try {
      const s = await stat(this.P.liveWatchState);
      const key = `${s.mtimeMs}:${s.size}`;
      if (key !== this.watchStateKey) {
        const w = JSON.parse(await readFile(this.P.liveWatchState, 'utf8'));
        this.watchStateKey = key;
        this.f2b = w.f2b ?? { installed: null };
        if (Array.isArray(this.f2b.bans)) this.bans = this.f2b.bans.map((b) => ({ ip: str(b.ip, 64), jail: this.f2b.jail ?? 'sshd', at: b.at, until: b.until ?? null }));
      }
    } catch {
      /* no watcher yet */
    }
  }

  // ---------------- per-second work ----------------

  async sample() {
    const read = (f) => readFile(join(this.P.proc, f), 'utf8').catch(() => '');
    const [st, mem, net, load] = await Promise.all([read('stat'), read('meminfo'), read('net/dev'), read('loadavg')]);
    if (!st) return null;
    const t = this.now();
    const cpu = parseProcStat(st);
    const m = parseMeminfo(mem);
    const n = parseNetDev(net);
    const prev = this.prev;
    this.prev = { t, cpu, rx: n.rx, tx: n.tx };
    const dt = prev ? (t - prev.t) / 1000 : 0;
    const rate = (a, b) => (dt > 0 && b >= a ? ((b - a) * 8) / dt / 1e6 : null);
    return {
      t,
      cpu: r2(prev ? cpuPct(prev.cpu, cpu) : null),
      mem: r2(m.totalB ? (m.usedB / m.totalB) * 100 : null),
      used: m.usedB || null,
      total: m.totalB || null,
      rx: r2(prev ? rate(prev.rx, n.rx) : null),
      tx: r2(prev ? rate(prev.tx, n.tx) : null),
      load: r2(parseLoadavg(load)[0] ?? null),
    };
  }

  async tick() {
    const now = this.now();
    const s = await this.sample();
    if (s) {
      this.samples.push(s);
      while (this.samples.length && this.samples[0].t < now - RING_MS) this.samples.shift();
    }
    if (now % 5000 < 1000) await this.refresh();
    this.flushDies(now);
    for (const [k, j] of this.jobs) if (now - (j.seen ?? j.start) > JOB_TIMEOUT_MS[k]) this.jobs.delete(k);
    this.prune(now);
    if (!this.clients.size) return;
    for (const c of [...this.clients]) {
      if (this.sessions && !this.sessions.peek(c.sid, now)) {
        this.write(c, msg('bye', { reason: 'signed out' }));
        c.res.end();
        this.clients.delete(c);
      }
    }
    const pings = this.pings.filter((p) => p.t > (this.pingSent ?? 0));
    if (this.pings.length) this.pingSent = this.pings.at(-1).t;
    this.broadcast('tick', { t: now, s, p: pings, ...this.state(now) });
  }

  prune(now) {
    while (this.fails.length && this.fails[0].t < now - SSH_WINDOW_MS) this.fails.shift();
    while (this.pings.length && this.pings[0].t < now - RING_MS) this.pings.shift();
    this.runs = this.runs.filter((r) => r.end > now - RING_MS - 60_000);
    this.bans = this.bans.filter((b) => b.until == null || b.until > now);
  }

  state(now) {
    return { jobs: this.jobList(now), sched: this.sched(now), ssh: this.sshStats(now), runs: this.runs, probe: this.probe ? { at: this.probe.at, every: this.probe.every } : null };
  }

  hello(now = this.now()) {
    return { t: now, samples: this.samples, pings: this.pings, events: this.events.slice(-HELLO_EVENTS), ...this.state(now) };
  }

  /** True while someone has the Live page (or any page) open; the probe pulses faster then. */
  watching() {
    return this.clients.size > 0;
  }

  // ---------------- events ----------------

  add(e) {
    const now = this.now();
    const t = Number.isFinite(e.t) ? e.t : now;
    if (this.backfilling && t < now - BACKFILL_MS) return null;
    const item = {
      id: ++this.seq,
      t,
      src: e.src ?? 'dedi',
      text: str(e.text, 200),
      meta: str(e.meta ?? '', 300),
      badge: e.badge ?? null,
      chg: Boolean(e.chg),
      quiet: Boolean(e.quiet),
      det: e.det ?? null,
      toast: !this.backfilling && Boolean(e.toast),
    };
    this.events.push(item);
    if (this.events.length > MAX_EVENTS) this.events.splice(0, this.events.length - MAX_EVENTS);
    if (!this.backfilling) this.broadcast('ev', item);
    return item;
  }

  line(src, l) {
    let r;
    try {
      r = JSON.parse(l);
    } catch {
      return;
    }
    if (!r || typeof r !== 'object' || !Number.isFinite(r.t)) return;
    try {
      if (src === 'collector') this.onCollector(r);
      else this.onWatch(r);
    } catch (e) {
      this.log.error?.(`[live] ${src}: ${e.message}`);
    }
  }

  /** Things the web server itself saw: sign-ins and the like. */
  activity(entries) {
    for (const a of Array.isArray(entries) ? entries : [entries]) this.add(activityEvent({ ...a, t: a.t ?? this.now() }));
  }

  onCollector(r) {
    const t = r.t;
    if (r.type === 'run' && r.phase === 'start') {
      const steps = (Array.isArray(r.steps) ? r.steps : []).slice(0, 8).map((s) => ({ k: str(s.k, 20), label: str(s.label, 40), d: str(s.d, 80), state: ['system', 'docker', 'security'].includes(s.k) ? 'run' : 'queued', ms: null }));
      this.jobs.set('collector', { kind: 'collector', icon: 'server', title: `Collector run #${fmtNum(r.no)}`, start: t, est: r.est ?? this.lastRunMs, no: r.no, steps });
      this.add({ t, src: 'dedi', text: `Collector run #${fmtNum(r.no)} started`, quiet: true });
    } else if (r.type === 'step') {
      const j = this.jobs.get('collector');
      const s = j?.no === r.no ? j.steps.find((x) => x.k === r.k) : null;
      if (!s) return;
      s.state = 'done';
      s.ms = r.ms;
      const next = j.steps.find((x) => x.state === 'queued');
      if (next && j.steps.slice(0, j.steps.indexOf(next)).every((x) => x.state === 'done')) next.state = 'run';
    } else if (r.type === 'run' && r.phase === 'end') {
      const j = this.jobs.get('collector');
      const start = j?.no === r.no ? j.start : t - (r.ms ?? 0);
      const labels = new Map((j?.steps ?? []).map((s) => [s.k, s.label]));
      this.jobs.delete('collector');
      this.runs.push({ start, end: t });
      this.lastRunMs = r.ms ?? this.lastRunMs;
      const f = r.sum?.findings;
      const errs = r.sum?.errors?.length ?? 0;
      this.add({
        t,
        src: 'dedi',
        text: `Collector run #${fmtNum(r.no)} finished`,
        meta: `${secs(r.ms)} · ${f ? `${plural(f.open, 'open finding')}${f.pushed ? ` · ${plural(f.pushed, 'push', 'pushes')}` : ''}` : 'done'}`,
        badge: errs ? ['warn', 'Partial'] : null,
        det: { kind: 'run', sum: r.sum ?? null, steps: Object.entries(r.steps ?? {}).map(([k, ms]) => ({ k, label: labels.get(k) ?? k, ms })) },
      });
      if (!this.backfilling) this.broadcast('state', { t, why: 'collector' });
    } else if (r.type === 'scan' && r.phase === 'start') {
      this.jobs.set('scan', { kind: 'scan', icon: 'scan-line', title: 'Home port scan', start: t, est: this.lastScanMs, sub: `${r.ports} ports on your home IP, from the dedi` });
      this.add({ t, src: 'security', text: 'Port scan of your home IP started', meta: `from the dedi · ${r.ports} common ports`, quiet: true });
    } else if (r.type === 'scan' && r.phase === 'end') {
      this.jobs.delete('scan');
      this.lastScanMs = r.ms;
      const open = Array.isArray(r.open) ? r.open.filter(Number.isInteger) : [];
      if (!r.ok) this.add({ t, src: 'security', text: 'Port scan of your home IP did not finish', meta: secs(r.ms), badge: ['warn', 'Failed'], chg: true });
      else if (open.length) this.add({ t, src: 'security', text: `Your home IP has ${plural(open.length, 'open port')}`, meta: `${open.join(', ')} · scanned from the dedi`, badge: ['crit', 'Open'], chg: true, toast: true });
      else this.add({ t, src: 'security', text: 'Nothing open on your home IP', meta: `${r.scanned} ports in ${secs(r.ms)}`, badge: ['good', 'All closed'] });
    } else if (r.type === 'activity') {
      this.add(activityEvent(r));
    } else if (r.type === 'push') {
      const ok = Boolean(r.sent);
      this.add({ t, src: 'push', text: `${ok ? 'Push sent' : 'Push not sent'}: ${str(r.title, 120)}`, meta: ok ? `priority ${r.priority ?? 3} · to your phone` : str(r.error ?? 'not sent', 120), badge: ok ? ['info', 'Sent'] : ['warn', 'Not sent'], chg: true, toast: !r.test });
    }
  }

  onWatch(r) {
    const t = r.t;
    switch (r.k) {
      case 'ssh':
        return this.ssh(r);
      case 'ban': {
        const ip = str(r.ip, 64);
        if (!this.bans.some((b) => b.ip === ip)) this.bans.push({ ip, jail: str(r.jail, 30), at: t, until: this.f2b.bantime > 0 ? t + this.f2b.bantime * 1000 : null });
        const tries = this.fails.filter((f) => f.ip === ip && f.t > (this.counted.get(ip) ?? 0)).length;
        this.counted.set(ip, t);
        return this.add({ t, src: 'security', text: `fail2ban banned ${ip}`, meta: `${str(r.jail, 30)}${tries ? ` · ${plural(tries, 'failed login')}` : ''}${this.f2b.bantime ? ` · banned for ${dur(this.f2b.bantime)}` : ''}${r.restored ? ' · restored after a restart' : ''}`, badge: ['serious', 'Banned'], chg: true });
      }
      case 'unban':
        this.counted.set(str(r.ip, 64), t);
        this.bans = this.bans.filter((b) => b.ip !== r.ip);
        return this.add({ t, src: 'security', text: `fail2ban unbanned ${str(r.ip, 64)}`, meta: 'ban expired', quiet: true });
      case 'ctr':
        return this.container(r);
      case 'sites':
        if (r.phase === 'start') {
          this.siteRows = [];
          this.jobs.set('sites', { kind: 'sites', icon: 'globe', title: 'Client site checks', start: t, total: int(r.n) ?? 0, done: 0, failing: 0 });
        } else if (r.phase === 'end') {
          const job = this.jobs.get('sites');
          this.jobs.delete('sites');
          const down = (r.n ?? 0) - (r.up ?? 0);
          const rows = (Array.isArray(r.rows) ? r.rows : this.siteRows).slice(0, 60).map((x) => ({ name: str(x.name, 80), ok: Boolean(x.ok), ms: Number.isFinite(x.ms) ? x.ms : null, e: x.e ? str(x.e, 160) : null }));
          return this.add({
            t,
            src: 'sites',
            text: 'Site checks finished',
            meta: `${r.up} of ${r.n} up${r.slow ? ` · slowest ${str(r.slow.name, 60)} ${secs(r.slow.ms)}` : ''}${job ? ` · ${secs(t - job.start)}` : ''}`,
            badge: down ? ['crit', `${down} down`] : ['good', 'All up'],
            chg: down > 0,
            det: { kind: 'sites', rows },
          });
        }
        return null;
      case 'site': {
        const job = this.jobs.get('sites');
        if (job) {
          job.done = int(r.done) ?? job.done + 1;
          if (!r.ok) job.failing++;
        }
        this.siteRows.push(r);
        return this.add({ t, src: 'sites', text: str(r.name, 80), meta: r.ok ? `up · ${secs(r.ms)}` : str(r.e ?? 'failed', 160), badge: r.ok ? null : ['crit', 'Failing'], chg: !r.ok, quiet: Boolean(r.ok) });
      }
      case 'incident':
        if (r.type === 'down') return this.add({ t, src: 'sites', text: `${str(r.site, 80)} is down`, meta: str(r.error ?? '', 160), badge: ['crit', 'Down'], chg: true, toast: true });
        if (r.type === 'recovered') return this.add({ t, src: 'sites', text: `${str(r.site, 80)} is back up`, meta: r.durationMs ? `down for ${dur(Math.round(r.durationMs / 1000))}` : '', badge: ['good', 'Recovered'], chg: true, toast: true });
        return null;
      case 'unit':
        if (r.unit === 'sitewatch-daily' && r.phase === 'done') return this.add({ t, src: 'push', text: 'Daily digest sent', meta: 'from the site monitor', badge: ['info', 'Sent'] });
        if (r.phase === 'failed') {
          if (r.unit === 'sitewatch-check') this.jobs.delete('sites');
          return this.add({ t, src: 'sites', text: r.unit === 'sitewatch-daily' ? 'The daily digest failed to run' : 'Site checks failed to run', meta: `journalctl -u ${r.unit} for why`, badge: ['warn', 'Failed'], chg: true });
        }
        return null;
      default:
        return null;
    }
  }

  ssh(r) {
    const t = r.t;
    const ip = str(r.ip, 64);
    const user = str(r.user, 40);
    if (r.kind === 'ok') {
      if (!this.lastLogin || t > this.lastLogin.t) this.lastLogin = { t, user, ip };
      const known = this.snap?.security?.ssh?.knownIps ?? [];
      const fresh = known.length > 0 && !known.includes(ip);
      return this.add({ t, src: 'security', text: `SSH login: ${user}`, meta: `${ip} · ${str(r.method, 30) || 'ssh'}`, badge: fresh ? ['warn', 'New place'] : null, chg: true, toast: fresh });
    }
    this.fails.push({ t, user, ip });
    const windowMs = (this.f2b.findtime ?? 600) * 1000;
    const from = Math.max(t - windowMs, this.counted.get(ip) ?? 0);
    const n = this.fails.filter((f) => f.ip === ip && f.t > from).length;
    const max = this.f2b.active ? this.f2b.maxretry : null;
    return this.add({ t, src: 'security', text: user ? `Failed SSH login for ${user}` : 'Failed SSH login', meta: `${ip} · ${!max ? `try ${n} in ${dur(windowMs / 1000)}` : n <= max ? `try ${n} of ${max}` : `${n} tries, over the limit of ${max}`}`, quiet: true });
  }

  container(r) {
    const t = r.t;
    const name = str(r.name, 120);
    const label = str(r.label, 120) || name;
    if (r.act === 'die') {
      if (r.code === 0 || r.code === 143) return this.add({ t, src: 'dedi', text: `${label} stopped`, meta: `exit code ${r.code}`, quiet: true });
      this.dies.set(name, { t, label, code: r.code ?? null });
      return null;
    }
    if (r.act === 'start') {
      const d = this.dies.get(name);
      if (d && t - d.t <= RESTART_HOLD_MS) {
        this.dies.delete(name);
        const day = localDay(t);
        const c = this.restarts.get(label);
        const n = c?.day === day ? c.n + 1 : 1;
        this.restarts.set(label, { day, n });
        return this.add({ t, src: 'dedi', text: `${label} restarted`, meta: `exit code ${d.code ?? '?'} · ${n === 1 ? 'first time today' : `${n} times today`}`, badge: ['serious', 'Restarting'], chg: true });
      }
      return this.add({ t, src: 'dedi', text: `${label} started`, quiet: true });
    }
    if (r.act === 'oom') return this.add({ t, src: 'dedi', text: `${label} ran out of memory`, meta: 'the kernel stopped it', badge: ['crit', 'Out of memory'], chg: true, toast: true });
    if (r.act === 'health') {
      const was = this.health.get(name);
      this.health.set(name, r.health);
      if (r.health === 'unhealthy') return this.add({ t, src: 'dedi', text: `${label} is unhealthy`, meta: 'its health check is failing', badge: ['warn', 'Unhealthy'], chg: true, toast: was !== 'unhealthy' });
      if (r.health === 'healthy') return this.add({ t, src: 'dedi', text: `${label} is healthy${was === 'unhealthy' ? ' again' : ''}`, meta: 'health check passing', badge: was === 'unhealthy' ? ['good', 'Healthy'] : null, chg: was === 'unhealthy', quiet: was !== 'unhealthy' });
    }
    return null;
  }

  /** Crashes that no start followed: report them as stopped. */
  flushDies(now) {
    for (const [name, d] of this.dies) {
      if (now - d.t <= RESTART_HOLD_MS) continue;
      this.dies.delete(name);
      this.add({ t: d.t, src: 'dedi', text: `${d.label} stopped`, meta: `exit code ${d.code ?? '?'} · not restarted`, badge: ['serious', 'Exited'], chg: true });
    }
  }

  // ---------------- the home probe ----------------

  /** Per-second ping samples and sweep progress, sent by the probe every few seconds. */
  probePulse(body, now = this.now()) {
    const samples = Array.isArray(body?.samples) ? body.samples.slice(-300) : [];
    let last = this.pings.at(-1)?.t ?? 0;
    for (const s of samples) {
      const t = Number(s?.t);
      const ms = s?.ms == null ? null : Number(s.ms);
      if (!Number.isFinite(t) || t <= last || Math.abs(now - t) > RING_MS) continue;
      if (ms != null && !(ms >= 0 && ms < 60_000)) continue;
      this.pings.push({ t, ms: ms == null ? null : Math.round(ms * 10) / 10 });
      last = t;
    }
    while (this.pings.length > 900) this.pings.shift();
    const j = body?.job;
    for (const k of ['sweep', 'lanscan']) if (this.jobs.has(k) && j?.kind !== k) this.jobs.delete(k);
    if (j && typeof j === 'object' && (j.kind === 'sweep' || j.kind === 'lanscan')) {
      if (j.end) {
        this.jobs.delete(j.kind);
      } else {
        let job = this.jobs.get(j.kind);
        if (!job) {
          job = { kind: j.kind, icon: j.kind === 'sweep' ? 'radio-tower' : 'scan-line', title: j.kind === 'sweep' ? 'Home network sweep' : 'Risky-port check of home devices', start: Number.isFinite(j.start) && Math.abs(now - j.start) < 600_000 ? j.start : now };
          this.jobs.set(j.kind, job);
          if (j.kind === 'sweep') this.add({ t: job.start, src: 'home', text: 'Network sweep started', meta: `${int(j.total) ? `${fmtNum(j.total)} addresses` : 'your network'}${str(j.cidr, 20) ? ` on ${str(j.cidr, 20)}` : ''}`, quiet: true });
          else this.add({ t: job.start, src: 'home', text: 'Risky-port check of home devices started', meta: `${int(j.devices) ?? '?'} devices`, quiet: true });
        }
        const phase = str(j.phase, 16);
        if (phase !== job.phase) job.phaseAt = now;
        Object.assign(job, { phase, done: int(j.done) ?? 0, total: int(j.total) ?? 0, answered: int(j.answered), seen: now });
      }
    }
  }

  /** A full probe report came in (once a minute). */
  probeCheckin({ report, result, now = this.now() }) {
    const p = result.probe;
    this.probe = { at: now, every: p.intervalSec ?? 60, sweepAt: p.sweepAt ?? null, publicIp: p.publicIp ?? null };
    const online = Object.values(result.devices ?? {}).filter((d) => now - d.lastSeen < ONLINE_MS).length;
    const lat = p.latency?.ms != null ? `ping ${Math.round(p.latency.ms)} ms` : 'no ping';
    const loss = p.latency?.loss != null ? ` · ${Math.round(p.latency.loss * 100)}% loss` : '';
    if (report?.sweep && Array.isArray(report.sweep.devices)) {
      this.jobs.delete('sweep');
      const fresh = (result.activity ?? []).filter((a) => /^New device/.test(a.title)).length;
      this.add({ t: now, src: 'home', text: 'Network sweep finished', meta: `${plural(report.sweep.devices.length, 'device')} answered · ${fresh ? `${fresh} new` : 'nothing new'}`, badge: fresh ? ['warn', 'New device'] : null, chg: fresh > 0 });
    } else {
      this.add({ t: now, src: 'home', text: 'Home probe checked in', meta: `${plural(online, 'device')} online · ${lat}${loss}`, quiet: true });
    }
    if (report?.lanScan?.results && typeof report.lanScan.results === 'object') {
      this.jobs.delete('lanscan');
      const open = Object.values(report.lanScan.results).reduce((n, xs) => n + (Array.isArray(xs) ? xs.length : 0), 0);
      this.add({ t: now, src: 'home', text: 'Risky-port check of home devices finished', meta: open ? `${plural(open, 'risky port')} open` : 'none open', badge: open ? ['warn', `${open} open`] : ['good', 'All closed'], chg: open > 0 });
    }
    if (report?.dediScan?.host) {
      const open = Array.isArray(report.dediScan.open) ? report.dediScan.open.length : 0;
      const n = open + (Array.isArray(report.dediScan.closed) ? report.dediScan.closed.length : 0);
      this.add({ t: now, src: 'security', text: 'Outside check of the dedi', meta: `${open} of ${n} listening ports answer from your home network`, quiet: true });
    }
    this.broadcast('state', { t: now, why: 'probe' });
  }

  // ---------------- what goes out every second ----------------

  jobList(now) {
    return [...this.jobs.values()].map((j) => {
      let sub = j.sub ?? '';
      let p = null;
      if (j.kind === 'sites') {
        p = j.total ? j.done / j.total : null;
        sub = `${j.done} of ${plural(j.total, 'site')}${j.failing ? ` · ${j.failing} failing` : ''}`;
      } else if (j.kind === 'sweep') {
        const f = j.total ? j.done / j.total : 0;
        p = j.phase === 'nudge' ? f * 0.4 : j.phase === 'listen' ? 0.4 + Math.min(1, (now - (j.phaseAt ?? now)) / 2500) * 0.2 : j.phase === 'names' ? 0.6 + f * 0.4 : null;
        sub = j.phase === 'nudge' ? `${fmtNum(j.done)} of ${fmtNum(j.total)} addresses` : j.phase === 'listen' ? 'waiting for devices to answer' : j.phase === 'names' ? `${j.answered ?? '?'} answered · looking up names` : '';
      } else if (j.kind === 'lanscan') {
        p = j.total ? j.done / j.total : null;
        sub = `${fmtNum(j.done)} of ${fmtNum(j.total)} port checks`;
      } else if (j.kind === 'collector') {
        const done = j.steps.filter((s) => s.state === 'done').length;
        p = j.steps.length ? done / j.steps.length : null;
      }
      return { kind: j.kind, icon: j.icon, title: j.title, start: j.start, est: j.est ?? null, p, sub, steps: j.steps ?? null };
    });
  }

  sched(now) {
    return schedule({ now, jobs: this.jobs, probe: this.probe, homeScanAt: this.snap?.homeScan?.t ?? null, digestAt: this.digestAt });
  }

  sshStats(now) {
    const fails = this.fails.filter((f) => f.t > now - SSH_WINDOW_MS);
    const buckets = Array.from({ length: 60 }, () => 0);
    const users = new Map();
    for (const f of fails) {
      const i = 59 - Math.floor((now - f.t) / 10_000);
      if (i >= 0 && i < 60) buckets[i]++;
      if (f.user) users.set(f.user, (users.get(f.user) ?? 0) + 1);
    }
    const lastFail = new Map(fails.map((f) => [f.ip, f.user]));
    const snapLogin = this.snap?.security?.ssh?.logins?.reduce((m, l) => (l.t > (m?.t ?? 0) ? l : m), null);
    const last = [this.lastLogin, snapLogin].filter(Boolean).sort((a, b) => b.t - a.t)[0] ?? null;
    return {
      min: fails.filter((f) => f.t > now - 60_000).length,
      ten: fails.length,
      buckets,
      users: [...users].sort((a, b) => b[1] - a[1]).slice(0, 9),
      bans: this.bans
        .filter((b) => b.until == null || b.until > now)
        .sort((a, b) => (a.until ?? Infinity) - (b.until ?? Infinity))
        .slice(0, 20)
        .map((b) => ({ ...b, user: lastFail.get(b.ip) ?? null })),
      f2b: { installed: this.f2b.installed ?? null, active: Boolean(this.f2b.active), maxretry: this.f2b.maxretry ?? null, bantime: this.f2b.bantime ?? null },
      lastLogin: last ? { t: last.t, user: last.user, ip: last.ip } : null,
    };
  }

  // ---------------- the stream ----------------

  /** Open an SSE stream for a signed-in session. false when too many are open already. */
  attach(req, res, session) {
    const mine = [...this.clients].filter((c) => c.sid === session.id).length;
    if (this.clients.size >= MAX_CLIENTS || mine >= MAX_PER_SESSION) return false;
    res.writeHead(200, { ...this.headers, 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-store, no-transform', 'X-Accel-Buffering': 'no' });
    req.socket.setTimeout(0);
    req.socket.setNoDelay(true);
    req.socket.setKeepAlive(true, 30_000);
    const c = { res, sid: session.id };
    this.clients.add(c);
    const drop = () => this.clients.delete(c);
    req.on('close', drop);
    res.on('error', drop);
    this.write(c, `retry: 3000\n\n${msg('hello', this.hello())}`);
    return true;
  }

  write(c, s) {
    if (c.res.writableLength > 1024 * 1024) {
      // A client that stopped reading; let it reconnect when it can.
      c.res.destroy();
      this.clients.delete(c);
      return;
    }
    c.res.write(s);
  }

  broadcast(type, data) {
    if (!this.clients.size) return;
    const s = msg(type, data);
    for (const c of [...this.clients]) this.write(c, s);
  }
}

const msg = (type, data) => `event: ${type}\ndata: ${JSON.stringify(data)}\n\n`;
