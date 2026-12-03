// The Live page: live files, the watcher's parsers, the hub, and the /api/live and /api/probe/pulse endpoints.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, mkdirSync, writeFileSync, appendFileSync, renameSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { appendLive, liveWriter, Tailer } from '../dashboard/lib/livelog.mjs';
import { journalRecord, SeenRecently, parseFail2banLine, parseBanList, dockerRecord, SiteRun } from '../dashboard/collector/watch.mjs';
import { LiveHub, schedule, activityEvent } from '../dashboard/server/live.mjs';
import { dashPaths } from '../dashboard/lib/config.mjs';
import { createApp } from '../dashboard/server/server.mjs';
import { hashPassword, sha256 } from '../dashboard/server/auth.mjs';
import { parsePingLine } from '../dashboard/probe/probe.mjs';

const tmp = () => mkdtempSync(join(tmpdir(), 'nw-live-'));
const T = Date.parse('2026-12-01T21:00:00Z');

// ---------------- live files ----------------

test('appendLive writes JSON lines and rotates a file past the limit', async () => {
  const dir = tmp();
  const f = join(dir, 'live', 'x.jsonl');
  await appendLive(f, [{ a: 1 }, { a: 2 }]);
  assert.deepEqual(readFileSync(f, 'utf8').trim().split('\n').map(JSON.parse), [{ a: 1 }, { a: 2 }]);
  await appendLive(f, { a: 3 }, { maxBytes: 10 });
  assert.ok(existsSync(`${f}.1`), 'old file kept as .1');
  assert.equal(readFileSync(f, 'utf8'), '{"a":3}\n');
  rmSync(dir, { recursive: true, force: true });
});

test('liveWriter keeps order and never throws', async () => {
  const dir = tmp();
  const f = join(dir, 'w.jsonl');
  const w = liveWriter(f);
  for (let i = 0; i < 20; i++) w({ i });
  await w.flush();
  assert.deepEqual(readFileSync(f, 'utf8').trim().split('\n').map((l) => JSON.parse(l).i), [...Array(20).keys()]);
  const bad = liveWriter(join(dir, 'w.jsonl', 'nope', 'x.jsonl')); // parent is a file: the append fails quietly
  bad({ x: 1 });
  await bad.flush();
  rmSync(dir, { recursive: true, force: true });
});

test('Tailer: backfill skips the cut line, waits for whole lines, survives truncation and rotation', async () => {
  const dir = tmp();
  const f = join(dir, 't.jsonl');
  writeFileSync(f, 'old-line-1\nold-line-2\nold-line-3\n');
  const got = [];
  const t = new Tailer(f, { backfillBytes: 15, onLine: (l) => got.push(l) });
  await t.poll();
  assert.deepEqual(got, ['old-line-3'], 'only the whole lines inside the backfill window');
  appendFileSync(f, 'half');
  await t.poll();
  assert.deepEqual(got, ['old-line-3']);
  appendFileSync(f, '-done\n');
  await t.poll();
  assert.deepEqual(got.at(-1), 'half-done');
  writeFileSync(f, 'after-truncate\n');
  await t.poll();
  assert.equal(got.at(-1), 'after-truncate');
  renameSync(f, `${f}.1`);
  writeFileSync(f, 'rotated-a\nrotated-b-is-longer-than-before\n');
  await t.poll();
  assert.deepEqual(got.slice(-2), ['rotated-a', 'rotated-b-is-longer-than-before']);
  rmSync(dir, { recursive: true, force: true });
});

test('Tailer: a file that appears later is read from the start', async () => {
  const dir = tmp();
  const f = join(dir, 'late.jsonl');
  const got = [];
  const t = new Tailer(f, { backfillBytes: 0, onLine: (l) => got.push(l) });
  await t.poll();
  writeFileSync(f, 'first\nsecond\n');
  await t.poll();
  assert.deepEqual(got, ['first', 'second']);
  rmSync(dir, { recursive: true, force: true });
});

// ---------------- the watcher ----------------

const jl = (msg, sec = T / 1000, extra = {}) => ({ __REALTIME_TIMESTAMP: String(sec * 1e6), MESSAGE: msg, SYSLOG_IDENTIFIER: 'sshd', ...extra });

test('journalRecord counts one failed SSH connection once, however many lines sshd writes', () => {
  const seen = new SeenRecently();
  const lines = ['Invalid user admin from 203.0.113.9 port 51234', 'Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2', 'Connection closed by invalid user admin 203.0.113.9 port 51234 [preauth]'];
  const recs = lines.map((m) => journalRecord(jl(m), seen)).filter(Boolean);
  assert.equal(recs.length, 1);
  assert.deepEqual(recs[0], { t: T, k: 'ssh', kind: 'fail', user: 'admin', ip: '203.0.113.9' });
  assert.ok(journalRecord(jl('Invalid user admin from 203.0.113.9 port 51240'), seen), 'a new connection counts again');
  const ok = journalRecord(jl('Accepted publickey for root from 198.51.100.4 port 2222 ssh2: ED25519 SHA256:abc'), seen);
  assert.deepEqual(ok, { t: T, k: 'ssh', kind: 'ok', user: 'root', ip: '198.51.100.4', method: 'publickey' });
  assert.equal(journalRecord(jl('pam_unix(sshd:session): session opened for user root'), seen), null);
});

test('journalRecord reads the site monitor units from systemd', () => {
  assert.deepEqual(journalRecord(jl('Starting sitewatch-check.service - Night Watch checks...', T / 1000, { UNIT: 'sitewatch-check.service' })), { t: T, k: 'unit', unit: 'sitewatch-check', phase: 'start' });
  assert.equal(journalRecord(jl('Finished sitewatch-daily.service - digest.', T / 1000, { UNIT: 'sitewatch-daily.service' })).phase, 'done');
  assert.equal(journalRecord(jl("sitewatch-check.service: Failed with result 'exit-code'.", T / 1000, { UNIT: 'sitewatch-check.service' })).phase, 'failed');
  assert.equal(journalRecord(jl('sitewatch-check.service: Deactivated successfully.', T / 1000, { UNIT: 'sitewatch-check.service' })), null);
  assert.equal(journalRecord(jl('Starting other.service', T / 1000, { UNIT: 'other.service' })), null);
});

test('fail2ban log lines and ban lists', () => {
  const ban = parseFail2banLine('2026-12-01 21:05:07,123 fail2ban.actions        [811]: NOTICE  [sshd] Ban 203.0.113.9');
  assert.equal(ban.k, 'ban');
  assert.equal(ban.jail, 'sshd');
  assert.equal(ban.ip, '203.0.113.9');
  assert.equal(ban.t, new Date('2026-12-01T21:05:07').getTime());
  assert.equal(parseFail2banLine('2026-12-01 21:15:07,1 fail2ban.actions [811]: NOTICE [sshd] Unban 203.0.113.9').k, 'unban');
  assert.equal(parseFail2banLine('2026-12-01 21:15:07,1 fail2ban.actions [811]: NOTICE [sshd] Restore Ban 203.0.113.9').restored, true);
  assert.equal(parseFail2banLine('2026-12-01 21:05:06,1 fail2ban.filter [811]: INFO [sshd] Found 203.0.113.9 - 2026-12-01 21:05:06'), null);
  const list = parseBanList('203.0.113.9 \t2026-12-01 21:05:07 + 600 = 2026-12-01 21:15:07\n198.51.100.2 \t2026-12-01 20:00:00 + -1 = 9999-12-31 23:59:59\n');
  assert.equal(list.length, 2);
  assert.equal(list[0].until - list[0].at, 600_000);
  assert.equal(list[1].until, null);
});

test('dockerRecord keeps starts, crashes, OOM and health changes, and names Coolify containers', () => {
  const ev = (Action, attrs = {}) => ({ Type: 'container', Action, timeNano: T * 1e6, Actor: { ID: 'abc', Attributes: { name: 'api-o12oalwcs808vz3f8u3b3uv6', 'coolify.resourceName': 'shop-o12oalwcs808vz3f8u3b3uv6', 'com.docker.compose.service': 'api', ...attrs } } });
  assert.deepEqual(dockerRecord(ev('die', { exitCode: '1' })), { t: T, k: 'ctr', act: 'die', name: 'api-o12oalwcs808vz3f8u3b3uv6', label: 'shop · api', code: 1 });
  assert.equal(dockerRecord(ev('health_status: unhealthy')).health, 'unhealthy');
  assert.equal(dockerRecord(ev('start')).act, 'start');
  assert.equal(dockerRecord(ev('exec_start: sh -c true')), null);
  assert.equal(dockerRecord({ ...ev('start'), Type: 'network' }), null);
});

test('SiteRun turns the site monitor progress into named results and a summary', () => {
  const run = new SiteRun(() => new Map([['a', 'A shop'], ['b', 'B blog']]));
  assert.deepEqual(run.line({ t: T, run: T, n: 2 }), [{ t: T, k: 'sites', phase: 'start', n: 2 }]);
  const one = run.line({ t: T + 400, s: 'a', ok: true, ms: 380 });
  assert.equal(one.length, 1);
  assert.equal(one[0].name, 'A shop');
  const two = run.line({ t: T + 900, s: 'b', ok: false, ms: 9000, e: 'timeout' });
  assert.equal(two.length, 2);
  assert.deepEqual(two[1], { t: T + 900, k: 'sites', phase: 'end', n: 2, up: 1, slow: { name: 'A shop', ms: 380 }, rows: [{ name: 'A shop', ok: true, ms: 380 }, { name: 'B blog', ok: false, ms: 9000, e: 'timeout' }] });
  assert.deepEqual(run.line({ t: T, s: 'a', ok: true, ms: 1 }), [], 'lines outside a run are ignored');
});

test('parsePingLine reads Windows and Linux ping output', () => {
  assert.equal(parsePingLine('Reply from 1.1.1.1: bytes=32 time=17ms TTL=57'), 17);
  assert.equal(parsePingLine('64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=17.3 ms'), 17.3);
  assert.equal(parsePingLine('Request timed out.'), null);
  assert.equal(parsePingLine('    Minimum = 17ms, Maximum = 20ms, Average = 18ms'), undefined);
});

// ---------------- the hub ----------------

function hubAt(now, dir = tmp()) {
  const clock = { now };
  const hub = new LiveHub({ paths: dashPaths({ DASH_DATA: dir, DASH_PROC: join(dir, 'proc') }), now: () => clock.now, log: { error() {} } });
  return { hub, clock, dir };
}

test('hub: a collector run shows as a job with steps, then one finished event with details', () => {
  const { hub } = hubAt(T + 5000);
  const steps = [{ k: 'system', label: 'System stats', d: '' }, { k: 'docker', label: 'Docker', d: '' }, { k: 'security', label: 'Security', d: '' }, { k: 'sites', label: 'Client sites', d: '' }, { k: 'findings', label: 'Findings', d: '' }];
  hub.onCollector({ t: T, type: 'run', phase: 'start', no: 7, steps });
  let job = hub.jobList(T + 100)[0];
  assert.equal(job.kind, 'collector');
  assert.deepEqual(job.steps.map((s) => s.state), ['run', 'run', 'run', 'queued', 'queued']);
  for (const k of ['system', 'docker', 'security']) hub.onCollector({ t: T + 10, type: 'step', no: 7, k, ms: 10 });
  job = hub.jobList(T + 100)[0];
  assert.deepEqual(job.steps.map((s) => s.state), ['done', 'done', 'done', 'run', 'queued']);
  hub.onCollector({ t: T + 4000, type: 'run', phase: 'end', no: 7, ms: 4000, steps: { system: 10, docker: 400, security: 2900, sites: 90, findings: 50 }, sum: { findings: { open: 5, pushed: 1 }, errors: [] } });
  assert.equal(hub.jobs.size, 0);
  assert.deepEqual(hub.runs, [{ start: T, end: T + 4000 }]);
  const done = hub.events.at(-1);
  assert.equal(done.text, 'Collector run #7 finished');
  assert.equal(done.meta, '4.0 s · 5 open findings · 1 push');
  assert.equal(done.det.kind, 'run');
  assert.equal(done.det.steps[2].label, 'Security');
});

test('hub: a crash and a quick start is one restart; a crash alone becomes "stopped"', () => {
  const { hub } = hubAt(T);
  hub.onWatch({ t: T, k: 'ctr', act: 'die', name: 'x', label: 'shop · api', code: 1 });
  assert.equal(hub.events.length, 0, 'held back to see whether it comes back');
  hub.onWatch({ t: T + 1500, k: 'ctr', act: 'start', name: 'x', label: 'shop · api' });
  assert.equal(hub.events.at(-1).text, 'shop · api restarted');
  assert.match(hub.events.at(-1).meta, /exit code 1 · first time today/);
  hub.onWatch({ t: T + 5000, k: 'ctr', act: 'die', name: 'x', label: 'shop · api', code: 137 });
  hub.flushDies(T + 30_000);
  assert.equal(hub.events.at(-1).text, 'shop · api stopped');
  assert.deepEqual(hub.events.at(-1).badge, ['serious', 'Exited']);
  hub.onWatch({ t: T + 40_000, k: 'ctr', act: 'die', name: 'y', label: 'job', code: 0 });
  assert.equal(hub.events.at(-1).quiet, true, 'a clean exit is quiet');
});

test('hub: SSH failures fill the per-10-second bars and the username list; a ban restarts the count', () => {
  const { hub } = hubAt(T);
  hub.f2b = { installed: true, active: true, maxretry: 5, bantime: 600, findtime: 600 };
  for (let i = 0; i < 5; i++) hub.onWatch({ t: T - 25_000 + i * 1000, k: 'ssh', kind: 'fail', user: i ? 'root' : 'admin', ip: '203.0.113.9' });
  assert.equal(hub.events.at(-1).meta, '203.0.113.9 · try 5 of 5');
  hub.onWatch({ t: T - 19_000, k: 'ban', jail: 'sshd', ip: '203.0.113.9' });
  assert.match(hub.events.at(-1).meta, /5 failed logins · banned for 10 min/);
  hub.onWatch({ t: T - 1000, k: 'ssh', kind: 'fail', user: 'root', ip: '203.0.113.9' });
  assert.equal(hub.events.at(-1).meta, '203.0.113.9 · try 1 of 5');
  const s = hub.sshStats(T);
  assert.equal(s.ten, 6);
  assert.equal(s.min, 6);
  assert.equal(s.buckets.length, 60);
  assert.equal(s.buckets.reduce((a, b) => a + b, 0), 6);
  assert.equal(s.buckets[59], 1);
  assert.deepEqual(s.users[0], ['root', 5]);
  assert.equal(s.bans[0].ip, '203.0.113.9');
  assert.equal(s.bans[0].until, T - 19_000 + 600_000);
});

test('hub: an SSH login from a new address is flagged and pops up', () => {
  const { hub } = hubAt(T);
  hub.snap = { security: { ssh: { knownIps: ['198.51.100.4'] } } };
  hub.onWatch({ t: T, k: 'ssh', kind: 'ok', user: 'root', ip: '198.51.100.4', method: 'publickey' });
  assert.equal(hub.events.at(-1).badge, null);
  hub.onWatch({ t: T + 1, k: 'ssh', kind: 'ok', user: 'root', ip: '203.0.113.50', method: 'password' });
  assert.deepEqual(hub.events.at(-1).badge, ['warn', 'New place']);
  assert.equal(hub.events.at(-1).toast, true);
  assert.equal(hub.sshStats(T + 2).lastLogin.ip, '203.0.113.50');
});

test('hub: probe pulses add pings in order and drive the sweep job', () => {
  const { hub } = hubAt(T);
  hub.probePulse({ samples: [{ t: T - 2000, ms: 18 }, { t: T - 1000, ms: null }, { t: T - 1000, ms: 5 }, { t: T - 99 * 60_000, ms: 4 }, { t: T, ms: 1e9 }] }, T);
  assert.deepEqual(hub.pings, [{ t: T - 2000, ms: 18 }, { t: T - 1000, ms: null }]);
  hub.probePulse({ samples: [], job: { kind: 'sweep', start: T, phase: 'nudge', done: 512, total: 1022, cidr: '192.168.1.0/22' } }, T);
  const job = hub.jobList(T)[0];
  assert.equal(job.kind, 'sweep');
  assert.equal(job.sub, '512 of 1,022 addresses');
  assert.ok(job.p > 0.19 && job.p < 0.21);
  assert.equal(hub.events.at(-1).text, 'Network sweep started');
  hub.probePulse({ samples: [], job: { kind: 'sweep', end: T + 4000 } }, T + 4000);
  assert.equal(hub.jobs.size, 0);
});

test('hub: samples /proc once a second into CPU, memory and network rates', async () => {
  const { hub, clock, dir } = hubAt(T);
  const proc = join(dir, 'proc');
  mkdirSync(join(proc, 'net'), { recursive: true });
  const put = (user, idle, rx, tx) => {
    writeFileSync(join(proc, 'stat'), `cpu  ${user} 0 0 ${idle} 0 0 0 0\n`);
    writeFileSync(join(proc, 'meminfo'), 'MemTotal: 1000 kB\nMemAvailable: 250 kB\n');
    writeFileSync(join(proc, 'net', 'dev'), `h1\nh2\n  eth0: ${rx} 0 0 0 0 0 0 0 ${tx} 0 0 0 0 0 0 0\n    lo: 9 0 0 0 0 0 0 0 9 0 0 0 0 0 0 0\n`);
    writeFileSync(join(proc, 'loadavg'), '1.50 1.00 0.50 1/100 1\n');
  };
  put(100, 900, 0, 0);
  const first = await hub.sample();
  assert.equal(first.cpu, null, 'no rate on the first sample');
  assert.equal(first.mem, 75);
  clock.now = T + 1000;
  put(150, 950, 1_250_000, 125_000);
  const s = await hub.sample();
  assert.equal(s.cpu, 50);
  assert.equal(s.rx, 10);
  assert.equal(s.tx, 1);
  assert.equal(s.load, 1.5);
  rmSync(dir, { recursive: true, force: true });
});

test('schedule: next runs from a fixed clock', () => {
  const now = new Date(2026, 11, 1, 21, 4, 30).getTime();
  const jobs = new Map([['sites', {}]]);
  const s = Object.fromEntries(schedule({ now, jobs, probe: { at: now - 20_000, every: 60, sweepAt: now - 100_000, publicIp: '198.51.100.1' }, homeScanAt: now - 60_000 }).map((x) => [x.k, x]));
  assert.equal(s.collector.next, new Date(2026, 11, 1, 21, 5, 0).getTime());
  assert.equal(s.probe.next, now + 40_000);
  assert.equal(s.sites.running, true);
  assert.equal(s.sites.next, new Date(2026, 11, 1, 21, 5, 0).getTime());
  // swept at 21:02:50, so due at 21:07:50; report rounds land at :05:10, :06:10, :07:10, :08:10
  assert.equal(s.sweep.next, now + 40_000 + 3 * 60_000, 'the first report round after five minutes');
  assert.equal(s.scan.next, new Date(2026, 11, 1, 21, 19, 0).getTime());
  assert.equal(s.digest.next, new Date(2026, 11, 2, 7, 30, 0).getTime());
  const none = Object.fromEntries(schedule({ now, probe: { at: now - 3600_000, every: 60 } }).map((x) => [x.k, x]));
  assert.equal(none.probe.late, true);
  assert.equal(none.probe.next, null);
  assert.equal(none.sweep.next, null);
  assert.equal(none.scan.next, null);
});

test('activityEvent maps collector and dashboard activity to the stream', () => {
  assert.deepEqual(activityEvent({ t: 1, kind: 'warn', title: 'New device on your network', detail: '192.168.1.9 · Home', area: 'Home' }), { t: 1, src: 'home', text: 'New device on your network', meta: '192.168.1.9 · Home', badge: ['warn', 'Check'], chg: true, quiet: false });
  assert.equal(activityEvent({ t: 1, kind: 'plain', title: 'Passkey removed', area: 'Dashboard' }).src, 'you');
});

test('hub: backfill rebuilds the last minutes from the live files on start', async () => {
  const now = Date.now();
  const { hub, dir } = hubAt(now);
  const P = dashPaths({ DASH_DATA: dir });
  await appendLive(P.liveCollector, [{ t: now - 3600_000, type: 'run', phase: 'start', no: 1, steps: [] }, { t: now - 60_000, type: 'run', phase: 'start', no: 2, steps: [] }, { t: now - 56_000, type: 'run', phase: 'end', no: 2, ms: 4000, steps: {}, sum: null }]);
  await appendLive(P.liveWatch, [{ t: now - 30_000, k: 'ssh', kind: 'fail', user: 'root', ip: '203.0.113.9' }]);
  await hub.start({ timers: false });
  assert.deepEqual(hub.events.map((e) => e.text), ['Collector run #2 started', 'Collector run #2 finished', 'Failed SSH login for root']);
  assert.equal(hub.events.some((e) => e.toast), false, 'no toasts for old news');
  assert.equal(hub.jobs.size, 0, 'the run from an hour ago is not still "running"');
  hub.stop();
  rmSync(dir, { recursive: true, force: true });
});

// ---------------- endpoints ----------------

const ORIGIN = 'https://nw.test';
const PASS = 'a long test password';
const PROBE_TOKEN = 'nwp_' + 'x'.repeat(40);
let dir, app, server, port, cookie;

before(async () => {
  dir = tmp();
  mkdirSync(join(dir, 'web'), { recursive: true });
  writeFileSync(join(dir, 'web', 'auth.json'), JSON.stringify({ user: 'owner', hash: await hashPassword(PASS), passkeys: [], probeTokenHash: sha256(PROBE_TOKEN) }));
  app = await createApp({ env: { DASH_DATA: dir, DASH_ORIGIN: ORIGIN, DASH_PROC: join(dir, 'noproc') }, log: { error() {} } });
  server = http.createServer((req, res) => app.handle(req, res));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
  const r = await call('POST', '/api/login', { user: 'owner', password: PASS }, { 'X-NW': '1', Origin: ORIGIN });
  cookie = /nw_session=([^;]+)/.exec(r.headers['set-cookie'][0])[1];
});

after(async () => {
  server.closeAllConnections?.();
  await new Promise((r) => server.close(r));
  await app.close();
  rmSync(dir, { recursive: true, force: true });
});

function call(method, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? null : Buffer.from(JSON.stringify(body));
    const req = http.request({ host: '127.0.0.1', port, method, path, headers: { ...(data ? { 'Content-Type': 'application/json', 'Content-Length': data.length } : {}), ...headers } }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try {
          json = JSON.parse(text);
        } catch {}
        resolve({ status: res.statusCode, headers: res.headers, json, text });
      });
    });
    req.on('error', reject);
    req.end(data);
  });
}

/** Open the SSE stream and collect messages until `until(messages)` says stop. */
function stream(headers, until, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const msgs = [];
    let buf = '';
    const req = http.get({ host: '127.0.0.1', port, path: '/api/live', headers }, (res) => {
      if (res.statusCode !== 200) {
        res.resume();
        return resolve({ status: res.statusCode, msgs });
      }
      const timer = setTimeout(() => {
        req.destroy();
        reject(new Error(`stream timed out; got ${msgs.map((m) => m.event).join(',')}`));
      }, timeoutMs);
      res.setEncoding('utf8');
      res.on('data', (c) => {
        buf += c;
        let i;
        while ((i = buf.indexOf('\n\n')) >= 0) {
          const block = buf.slice(0, i);
          buf = buf.slice(i + 2);
          const event = /^event: (.+)$/m.exec(block)?.[1];
          const data = /^data: (.+)$/m.exec(block)?.[1];
          if (event) msgs.push({ event, data: JSON.parse(data) });
        }
        if (until(msgs, res)) {
          clearTimeout(timer);
          req.destroy();
          resolve({ status: 200, headers: res.headers, msgs });
        }
      });
    });
    req.on('error', (e) => (e.code === 'ECONNRESET' ? null : reject(e)));
  });
}

test('/api/live needs a session', async () => {
  const r = await stream({}, () => true);
  assert.equal(r.status, 401);
});

test('/api/live streams hello, ticks and new events as they are written', async () => {
  const P = app.paths;
  let wrote = false;
  const r = await stream({ Cookie: `nw_session=${cookie}` }, (msgs) => {
    if (msgs.some((m) => m.event === 'hello') && !wrote) {
      wrote = true;
      appendLive(P.liveWatch, { t: Date.now(), k: 'ssh', kind: 'fail', user: 'oracle', ip: '192.0.2.77' });
    }
    // a tick sent before the SSH line was read can't count it yet, so wait for one after the event
    const ev = msgs.findIndex((m) => m.event === 'ev' && m.data.text === 'Failed SSH login for oracle');
    return ev >= 0 && msgs.some((m, i) => i > ev && m.event === 'tick');
  });
  assert.equal(r.status, 200);
  assert.match(r.headers['content-type'], /^text\/event-stream/);
  assert.equal(r.headers['x-accel-buffering'], 'no');
  assert.equal(r.headers['content-encoding'], undefined, 'never compressed, so nothing buffers it');
  const hello = r.msgs.find((m) => m.event === 'hello').data;
  for (const k of ['samples', 'pings', 'events', 'jobs', 'sched', 'ssh', 'runs']) assert.ok(k in hello, `hello has ${k}`);
  const tick = r.msgs.findLast((m) => m.event === 'tick').data;
  assert.equal(tick.sched.length, 6);
  assert.ok(tick.ssh.ten >= 1);
});

test('the stream ends when the session is revoked', async () => {
  const r2 = await call('POST', '/api/login', { user: 'owner', password: PASS }, { 'X-NW': '1', Origin: ORIGIN });
  const other = /nw_session=([^;]+)/.exec(r2.headers['set-cookie'][0])[1];
  let revoked = false;
  const r = await stream({ Cookie: `nw_session=${other}` }, (msgs) => {
    if (msgs.some((m) => m.event === 'hello') && !revoked) {
      revoked = true;
      app.sessions.revoke(other);
    }
    return msgs.some((m) => m.event === 'bye');
  });
  assert.ok(r.msgs.some((m) => m.event === 'bye'));
});

test('/api/probe/pulse takes the probe token and feeds the hub', async () => {
  const bad = await call('POST', '/api/probe/pulse', { samples: [] }, { Authorization: 'Bearer nwp_wrongwrongwrongwrongwrong' });
  assert.equal(bad.status, 401);
  const t = Date.now();
  const ok = await call('POST', '/api/probe/pulse', { v: 1, samples: [{ t: t - 1000, ms: 17.5 }, { t, ms: null }] }, { Authorization: `Bearer ${PROBE_TOKEN}` });
  assert.equal(ok.status, 200);
  assert.equal(ok.json.pulseSec, 30, 'nobody is watching');
  assert.deepEqual(app.live.pings.slice(-2), [{ t: t - 1000, ms: 17.5 }, { t, ms: null }]);
});
