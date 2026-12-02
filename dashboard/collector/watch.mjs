#!/usr/bin/env node
// Night Watch live watcher. Runs as root for as long as the server is up (nightwatch-watch.service) and writes what
// happens on the dedi to live/watch.jsonl, one line per event, for the dashboard's Live page: SSH logins and
// failures, fail2ban bans, containers starting, crashing and changing health, and the site monitor's checks as
// each site finishes. It only reads; it never changes anything on the machine.
//
//   node dashboard/collector/watch.mjs
import { execFile, spawn } from 'node:child_process';
import http from 'node:http';
import { existsSync, readFileSync } from 'node:fs';
import { rename, writeFile } from 'node:fs/promises';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { normalizeConfig } from '../../src/context.mjs';
import { dashPaths, loadDotEnv } from '../lib/config.mjs';
import { liveWriter, Tailer } from '../lib/livelog.mjs';
import { parseSshLog } from '../lib/parse.mjs';
import { friendlyName } from './docker.mjs';

const DOCKER_SOCKET = process.env.DOCKER_SOCKET || '/var/run/docker.sock';
const DOCKER_EVENTS = ['start', 'die', 'oom', 'health_status'];
const F2B_LOG = '/var/log/fail2ban.log';
const F2B_CLIENT = ['/usr/bin/fail2ban-client', '/usr/local/bin/fail2ban-client'].find((p) => existsSync(p)) ?? null;
const SSH_DEDUPE_MS = 2 * 60_000;

// ---------------- pure helpers (unit-tested) ----------------

/**
 * Remembers SSH connections already counted. sshd logs one failed attempt two or three times ("Invalid user",
 * "Failed password for invalid user", "Connection closed by invalid user"); the client port tells them apart.
 */
export class SeenRecently {
  constructor(ms = SSH_DEDUPE_MS) {
    this.ms = ms;
    this.map = new Map();
  }
  /** true the first time a key shows up within the window */
  first(key, t) {
    if (this.map.size > 2000) for (const [k, at] of this.map) if (t - at > this.ms) this.map.delete(k);
    const at = this.map.get(key);
    if (at != null && t - at <= this.ms) return false;
    this.map.set(key, t);
    return true;
  }
}

/** One `journalctl -o json` entry -> a watch record, or null. */
export function journalRecord(j, seen = new SeenRecently()) {
  if (!j || typeof j !== 'object') return null;
  const t = Math.floor(Number(j.__REALTIME_TIMESTAMP) / 1000) || Date.now();
  const msg = typeof j.MESSAGE === 'string' ? j.MESSAGE : '';
  if (typeof j.UNIT === 'string') {
    // systemd's own lines about a unit: "Starting …", "Finished …", "… Failed with result 'exit-code'."
    const m = /^(sitewatch-(?:check|daily))\.service$/.exec(j.UNIT);
    if (!m) return null;
    const phase = /^Starting\b/.test(msg) ? 'start' : /^Finished\b/.test(msg) ? 'done' : /Failed with result/.test(msg) ? 'failed' : null;
    return phase ? { t, k: 'unit', unit: m[1], phase } : null;
  }
  const [e] = parseSshLog(`${Math.floor(t / 1000)} host sshd: ${msg}`);
  if (!e) return null;
  if (e.kind === 'ok') return { t, k: 'ssh', kind: 'ok', user: e.user, ip: e.ip, method: e.method };
  const port = /\bport (\d+)/.exec(msg)?.[1] ?? '';
  if (!seen.first(`${e.ip} ${port || e.user}`, t)) return null;
  return { t, k: 'ssh', kind: 'fail', user: e.user ?? '', ip: e.ip };
}

const F2B_LINE = /^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)(?:,\d+)?\s+fail2ban\.actions\s*\[\d+\]:\s*\w+\s+\[([^\]]+)\]\s+(Ban|Unban|Restore Ban)\s+(\S+)/;

/** A /var/log/fail2ban.log line -> { t, k: 'ban'|'unban', jail, ip }, or null for every other line. */
export function parseFail2banLine(line) {
  const m = F2B_LINE.exec(line);
  if (!m) return null;
  const t = new Date(`${m[1]}T${m[2]}`).getTime();
  return { t: Number.isFinite(t) ? t : Date.now(), k: m[4] === 'Unban' ? 'unban' : 'ban', jail: m[3], ip: m[5], ...(m[4] === 'Restore Ban' ? { restored: true } : {}) };
}

/** `fail2ban-client get <jail> banip --with-time` -> [{ ip, at, until }]; until is null for a ban that never ends. */
export function parseBanList(text) {
  const out = [];
  for (const line of String(text).split('\n')) {
    const m = /^(\S+)\s+(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d) \+ (-?\d+) = /.exec(line.trim());
    if (!m) continue;
    const at = new Date(`${m[2]}T${m[3]}`).getTime();
    const secs = Number(m[4]);
    if (Number.isFinite(at)) out.push({ ip: m[1], at, until: secs < 0 ? null : at + secs * 1000 });
  }
  return out;
}

/** One Docker event -> a watch record, or null for the ones the Live page doesn't show. */
export function dockerRecord(ev) {
  if (ev?.Type !== 'container') return null;
  const action = String(ev.Action ?? ev.status ?? '');
  const base = action.split(':')[0].trim();
  if (!DOCKER_EVENTS.includes(base)) return null;
  const a = ev.Actor?.Attributes ?? {};
  const name = String(a.name ?? ev.Actor?.ID?.slice(0, 12) ?? '?');
  const t = ev.timeNano ? Math.floor(Number(ev.timeNano) / 1e6) : Number(ev.time) * 1000 || Date.now();
  const r = { t, k: 'ctr', act: base === 'health_status' ? 'health' : base, name, label: friendlyName(a, name) };
  if (base === 'die') {
    const code = Number(a.exitCode);
    if (Number.isFinite(code)) r.code = code;
  }
  if (base === 'health_status') r.health = action.split(':')[1]?.trim() ?? '';
  return r;
}

/**
 * Turns the site monitor's live.jsonl (a start line, then one line per site as it finishes) into watch records,
 * with site names and a summary once every site is in.
 */
export class SiteRun {
  constructor(names = () => new Map()) {
    this.names = names;
    this.run = null;
  }
  line(rec) {
    if (!rec || typeof rec !== 'object') return [];
    if (rec.run != null) {
      this.run = { id: rec.run, n: Number(rec.n) || 0, done: 0, up: 0, slow: null, rows: [], map: this.names() };
      return [{ t: rec.t, k: 'sites', phase: 'start', n: this.run.n }];
    }
    const r = this.run;
    if (!r || typeof rec.s !== 'string') return [];
    const name = r.map.get(rec.s) ?? rec.s;
    const ms = Number.isFinite(rec.ms) ? rec.ms : null;
    r.done++;
    if (rec.ok) {
      r.up++;
      if (ms != null && (!r.slow || ms > r.slow.ms)) r.slow = { name, ms };
    }
    r.rows.push({ name, ok: Boolean(rec.ok), ms, ...(rec.ok ? {} : { e: String(rec.e ?? '').slice(0, 160) }) });
    const out = [{ t: rec.t, k: 'site', s: rec.s, name, ok: Boolean(rec.ok), ms, done: r.done, n: r.n, ...(rec.ok ? {} : { e: String(rec.e ?? '').slice(0, 160) }) }];
    if (r.n && r.done >= r.n) {
      out.push({ t: rec.t, k: 'sites', phase: 'end', n: r.n, up: r.up, slow: r.slow, rows: r.rows });
      this.run = null;
    }
    return out;
  }
}

// ---------------- the running watcher ----------------

function sh(cmd, args, timeout = 10_000) {
  return new Promise((done) => execFile(cmd, args, { timeout, maxBuffer: 1024 * 1024 }, (err, stdout) => done({ ok: !err, out: String(stdout ?? '') })));
}

/** fail2ban's state for the sshd jail: settings and who is banned right now. */
async function fail2banState() {
  if (!F2B_CLIENT) return { installed: false };
  const ping = await sh(F2B_CLIENT, ['ping']);
  if (!/pong/.test(ping.out)) return { installed: true, active: false };
  const get = async (...a) => (await sh(F2B_CLIENT, ['get', 'sshd', ...a])).out.trim();
  const [bantime, maxretry, findtime, list] = await Promise.all([get('bantime'), get('maxretry'), get('findtime'), get('banip', '--with-time')]);
  const num = (s) => (/^-?\d+$/.test(s) ? Number(s) : null);
  return { installed: true, active: true, jail: 'sshd', bantime: num(bantime), maxretry: num(maxretry), findtime: num(findtime), bans: parseBanList(list).slice(0, 200) };
}

function siteNames(configPath) {
  return () => {
    try {
      const cfg = normalizeConfig(JSON.parse(readFileSync(configPath, 'utf8')));
      return new Map(cfg.sites.map((s) => [s.id, s.name ?? s.id]));
    } catch {
      return new Map();
    }
  };
}

/** Restart a child process (or stream) a few seconds after it ends, for as long as the watcher runs. */
function keepAlive(name, start, log) {
  let stopped = false;
  let current = null;
  let timer = null;
  const again = () => {
    if (stopped || timer) return;
    timer = setTimeout(() => {
      timer = null;
      run();
    }, 5000);
  };
  const run = () => {
    try {
      current = start(again);
    } catch (e) {
      log(`${name}: ${e.message}`);
      again();
    }
  };
  run();
  return () => {
    stopped = true;
    clearTimeout(timer);
    current?.();
  };
}

export async function main() {
  if (process.env.DASH_DOTENV) loadDotEnv(process.env.DASH_DOTENV);
  const P = dashPaths();
  const write = liveWriter(P.liveWatch);
  const log = (m) => console.error(`[watch] ${m}`);
  const seen = new SeenRecently();
  const emit = (r) => r && write(r);

  // fail2ban state, rewritten whenever a ban starts or ends, and once a minute to stay honest.
  let stateTimer = null;
  const saveState = async () => {
    const f2b = await fail2banState().catch((e) => ({ installed: Boolean(F2B_CLIENT), active: false, error: e.message }));
    const tmp = `${P.liveWatchState}.${process.pid}.tmp`;
    await writeFile(tmp, JSON.stringify({ t: Date.now(), f2b }));
    await rename(tmp, P.liveWatchState);
  };
  const stateSoon = () => {
    clearTimeout(stateTimer);
    stateTimer = setTimeout(() => saveState().catch((e) => log(`state: ${e.message}`)), 1500);
  };

  // SSH (sshd) and the site monitor's systemd units, from the journal as it is written.
  const stopJournal = keepAlive(
    'journalctl',
    (again) => {
      const child = spawn('journalctl', ['-f', '-n', '0', '-o', 'json', '--no-pager', 'SYSLOG_IDENTIFIER=sshd', 'SYSLOG_IDENTIFIER=sshd-session', '+', 'UNIT=sitewatch-check.service', 'UNIT=sitewatch-daily.service'], { stdio: ['ignore', 'pipe', 'ignore'] });
      const rl = createInterface({ input: child.stdout });
      rl.on('line', (line) => {
        try {
          emit(journalRecord(JSON.parse(line), seen));
        } catch {
          /* not JSON */
        }
      });
      child.on('error', (e) => log(`journalctl: ${e.message}`));
      child.on('exit', again);
      return () => child.kill();
    },
    log,
  );

  // Containers starting, dying, running out of memory and changing health, from Docker's event stream.
  const stopDocker = keepAlive(
    'docker',
    (again) => {
      const filters = encodeURIComponent(JSON.stringify({ type: ['container'], event: DOCKER_EVENTS }));
      let buf = '';
      const req = http.request({ socketPath: DOCKER_SOCKET, path: `/events?filters=${filters}`, method: 'GET' }, (res) => {
        if (res.statusCode !== 200) {
          res.resume();
          return again();
        }
        res.setEncoding('utf8');
        res.on('data', (c) => {
          buf += c;
          let i;
          while ((i = buf.indexOf('\n')) >= 0) {
            const line = buf.slice(0, i);
            buf = buf.slice(i + 1);
            if (!line.trim()) continue;
            try {
              emit(dockerRecord(JSON.parse(line)));
            } catch {
              /* partial or odd line */
            }
          }
        });
        res.on('end', again);
        res.on('error', again);
      });
      req.on('error', again);
      req.end();
      return () => req.destroy();
    },
    log,
  );

  // Files: fail2ban's log, the site monitor's per-run progress and its incident log.
  const sites = new SiteRun(siteNames(P.sitesConfig));
  const tails = [
    new Tailer(F2B_LOG, {
      onLine: (l) => {
        const r = parseFail2banLine(l);
        if (!r) return;
        emit(r);
        stateSoon();
      },
    }),
    new Tailer(P.sitesLive, { onLine: (l) => sites.line(JSON.parse(l)).forEach(emit) }),
    new Tailer(P.sitesEvents, {
      onLine: (l) => {
        const e = JSON.parse(l);
        emit({ t: e.t ?? Date.now(), k: 'incident', type: e.type, site: e.site ?? e.siteId, error: e.error ? String(e.error).slice(0, 160) : null, durationMs: e.durationMs ?? null });
      },
    }),
  ];
  for (const t of tails) await t.poll().catch(() => {}); // skip what is already there
  const tailTimer = setInterval(() => tails.forEach((t) => t.poll().catch(() => {})), 500);

  await saveState().catch((e) => log(`state: ${e.message}`));
  const stateEvery = setInterval(() => saveState().catch(() => {}), F2B_CLIENT ? 60_000 : 5 * 60_000);
  emit({ t: Date.now(), k: 'watch', phase: 'start' });
  log(`watching sshd, Docker, ${F2B_CLIENT ? 'fail2ban' : 'no fail2ban (not installed)'} and the site monitor; writing ${P.liveWatch}`);

  const stop = async () => {
    clearInterval(tailTimer);
    clearInterval(stateEvery);
    clearTimeout(stateTimer);
    stopJournal();
    stopDocker();
    await write.flush();
    process.exit(0);
  };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main().catch((e) => {
    console.error(`[watch] ${e?.stack ?? e}`);
    process.exit(1);
  });
}
