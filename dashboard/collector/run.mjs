#!/usr/bin/env node
// Night Watch dashboard collector. Runs once a minute as root (systemd timer):
// gathers host, Docker, security and site facts, writes snapshot.json, and pushes new findings.
//
//   node dashboard/collector/run.mjs [--dry-run] [--print]
//
// --dry-run  never push to ntfy (alerts are printed)
// --print    print a short summary of what was collected
import { readJson, writeJson } from '../../src/state.mjs';
import { notify } from '../../src/notify.mjs';
import { dashPaths, loadDotEnv } from '../lib/config.mjs';
import { addSample, bumpHourly, hourlyWindow, emptySeries } from '../lib/series.mjs';
import { computeFindings, DEFAULT_SETTINGS } from '../lib/findings.mjs';
import { planAlerts, alertMessages, EMPTY_ALERT_STATE } from '../lib/alerts.mjs';
import { diffActivity, loginActivity } from '../lib/activity.mjs';
import { appendJsonl, readJsonl, pruneJsonl } from '../lib/jsonl.mjs';
import { liveWriter } from '../lib/livelog.mjs';
import { collectSystem } from './system.mjs';
import { collectDocker, dockerVersion } from './docker.mjs';
import {
  collectAccounts,
  collectSshd,
  collectListening,
  collectFirewall,
  collectUpdates,
  collectReboot,
  collectFail2ban,
  readSshJournal,
} from './security.mjs';
import { collectSites } from './sites.mjs';
import { collectRoutes } from './routes.mjs';
import { scanHome, HOME_PORTS } from './exposure.mjs';

const args = new Set(process.argv.slice(2));
if (process.env.DASH_DOTENV) loadDotEnv(process.env.DASH_DOTENV);
const dryRun = args.has('--dry-run') || process.env.DASH_DRY_RUN === '1';
const P = dashPaths();
const errors = [];
// Progress for the Live page: run start, each step as it finishes, what the run found.
const live = liveWriter(P.liveCollector);
const say = (rec) => live({ t: Date.now(), ...rec });

async function safe(name, fn, fallback = null) {
  try {
    return await fn();
  } catch (e) {
    errors.push(`${name}: ${e.message}`);
    return fallback;
  }
}

/** SSH logins per (ip, user) for the "logins this week" table. */
function groupLogins(logins) {
  const m = new Map();
  for (const l of logins) {
    const k = `${l.ip} ${l.user}`;
    const g = m.get(k) ?? { ip: l.ip, user: l.user, n: 0, last: 0 };
    g.n++;
    g.last = Math.max(g.last, l.t);
    m.set(k, g);
  }
  return [...m.values()].sort((a, b) => b.n - a.n).slice(0, 30);
}

const EMPTY = {
  sys: null,
  docker: {},
  unhealthySince: {},
  sshCursor: null,
  ssh: { logins: [], failHours: {}, knownIps: null },
  updates: null,
  updatesAt: 0,
  homeScan: null,
  handledScanAt: 0,
  handledTestAt: 0,
  sites: null,
  baseline: null,
  lastSnapshot: null,
  restartNoted: {},
};

export async function collect(now = Date.now()) {
  const st = await readJson(P.collectorState, EMPTY);
  const [requests, probe, devices, decisions, settings] = await Promise.all([
    readJson(P.requests, {}),
    readJson(P.probe, null),
    readJson(P.devices, {}),
    readJson(P.decisions, {}),
    readJson(P.settings, DEFAULT_SETTINGS),
  ]);

  // Home exposure scan every 15 minutes, or when someone pressed "Run scan now".
  const scanRequested = (requests.scanAt ?? 0) > (st.handledScanAt ?? 0);
  const scanDue = Boolean(probe?.publicIp && (scanRequested || !st.homeScan || now - st.homeScan.t > 15 * 60_000 || st.homeScan.ip !== probe.publicIp));

  const no = (st.runNo ?? 0) + 1;
  st.runNo = no;
  const lastCount = st.lastSnapshot?.docker?.containers?.length;
  const t0 = Date.now();
  const timing = {};
  const stepDone = (k, from = t0) => (v) => {
    timing[k] = Date.now() - from;
    say({ type: 'step', no, k, ms: timing[k] });
    return v;
  };
  say({
    type: 'run',
    phase: 'start',
    no,
    est: st.lastRunMs ?? null,
    steps: [
      { k: 'system', label: 'System stats', d: 'CPU, memory, disk, network' },
      { k: 'docker', label: 'Docker', d: lastCount ? `${lastCount} containers` : 'containers' },
      { k: 'security', label: 'Security', d: 'accounts, sshd, ports, firewall, updates, SSH log' },
      { k: 'sites', label: 'Client sites', d: 'from the site monitor' },
      ...(scanDue ? [{ k: 'scan', label: 'Home port scan', d: `${HOME_PORTS.length} ports on your home IP` }] : []),
      { k: 'findings', label: 'Findings', d: 'compare, push if new' },
    ],
  });

  const updatesDue = !st.updates || now - st.updatesAt > 30 * 60_000;
  const [sys, [docker, dver], [accounts, sshd, listening, firewall, reboot, fail2ban, journal, freshUpdates]] = await Promise.all([
    safe('system', () => collectSystem(st.sys, now)).then(stepDone('system')),
    Promise.all([safe('docker', () => collectDocker(st.docker)), safe('docker version', dockerVersion)]).then(stepDone('docker')),
    Promise.all([
      safe('accounts', collectAccounts),
      safe('sshd', collectSshd),
      safe('listening', collectListening),
      safe('firewall', collectFirewall),
      safe('reboot', collectReboot),
      safe('fail2ban', collectFail2ban),
      safe('journal', () => readSshJournal(st.sshCursor, { now })),
      updatesDue ? safe('updates', collectUpdates) : null,
    ]).then(stepDone('security')),
  ]);

  let updates = st.updates;
  if (freshUpdates) {
    updates = freshUpdates;
    st.updatesAt = now;
  }

  // SSH journal: failures per hour, accepted logins, and the IPs that count as known.
  const ssh = st.ssh ?? EMPTY.ssh;
  const firstRun = st.sshCursor == null;
  if (journal?.ok) {
    for (const e of journal.events) {
      if (e.kind === 'fail') bumpHourly(ssh.failHours, e.t);
      else if (e.kind === 'ok') ssh.logins.push(e);
    }
    ssh.logins = ssh.logins.filter((l) => l.t > now - 30 * 86_400_000).slice(-3000);
    if (firstRun || ssh.knownIps == null) ssh.knownIps = [...new Set(ssh.logins.map((l) => l.ip))];
    st.sshCursor = journal.cursor;
  }
  bumpHourly(ssh.failHours, now, 0);

  // Unhealthy since: keep the earliest estimate per container name.
  const since = {};
  for (const c of docker?.containers ?? []) {
    if (c.state !== 'u') continue;
    since[c.name] = Math.min(st.unhealthySince?.[c.name] ?? Infinity, c.unhealthySince ?? now);
    c.unhealthySince = since[c.name];
  }

  const hostIp = sys?.info?.ip ?? null;
  const tSites = Date.now();
  const sites = await safe('sites', () => collectSites({ configPath: P.sitesConfig, dataDir: P.sitesData, hostIp, now, cache: st.sites }), st.sites);
  stepDone('sites', tSites)();
  // Which domain NPM sends to which container (Clients page). Read from NPM's data folder on the host.
  const routes = docker?.npmData ? await safe('routes', () => collectRoutes(docker.npmData)) : null;
  if (routes?.errors?.length) errors.push(...routes.errors.slice(0, 5).map((e) => `routes: ${e}`));

  let homeScan = st.homeScan;
  if (scanDue) {
    const tScan = Date.now();
    say({ type: 'scan', phase: 'start', ports: HOME_PORTS.length });
    homeScan = (await safe('home scan', () => scanHome(probe.publicIp))) ?? homeScan;
    stepDone('scan', tScan)();
    say({ type: 'scan', phase: 'end', ms: Date.now() - tScan, ok: homeScan?.t >= tScan, open: homeScan?.open ?? [], scanned: homeScan?.scanned ?? 0 });
  }
  if (scanRequested) st.handledScanAt = requests.scanAt;
  const tFindings = Date.now();

  const security = {
    accounts,
    sshd,
    listening,
    firewall,
    updates,
    reboot,
    fail2ban,
    ssh: {
      // logins from places not seen before (what the findings need) plus the newest few for display
      logins: ssh.logins.filter((l, i, all) => l.t > now - 7 * 86_400_000 && (!(ssh.knownIps ?? []).includes(l.ip) || i >= all.length - 20)),
      loginGroups: groupLogins(ssh.logins.filter((l) => l.t > now - 7 * 86_400_000)),
      knownIps: ssh.knownIps ?? [],
      failHours: hourlyWindow(ssh.failHours, 24 * 30, now).filter((h) => h.n),
      fail24h: hourlyWindow(ssh.failHours, 24, now).reduce((a, h) => a + h.n, 0),
    },
  };

  // First run: today's listening sockets become the baseline, silently.
  if (!st.baseline && listening) {
    st.baseline = { t: now, sockets: [...new Set(listening.filter((s) => s.proc !== 'docker-proxy' && s.addr !== '127.0.0.53' && !/^127\.|^::1$/.test(s.addr)).map((s) => `${s.proto}:${s.port}:${s.proc ?? '?'}`))] };
  }

  const snap = {
    v: 1,
    t: now,
    system: sys ? { info: sys.info, sample: sys.sample } : null,
    docker: docker ? { version: dver, containers: docker.containers, hidden: docker.hidden } : null,
    security,
    baseline: st.baseline,
    homeScan,
    sites: sites ? { slowMs: sites.slowMs, count: sites.count, ranges: sites.ranges, error: sites.error ?? null, clients: sites.clients ?? null, expiry: sites.expiry ?? null } : null,
    routes: routes?.routes ?? null,
    // whether pushes can go out; the topic itself stays out of the snapshot
    push: { configured: Boolean(process.env.NTFY_TOPIC), server: (process.env.NTFY_SERVER || 'https://ntfy.sh').replace(/^https?:\/\//, '').replace(/\/+$/, '') },
    errors,
  };

  // Series
  const series = await readJson(P.series, emptySeries());
  const containers = docker?.containers ?? [];
  addSample(series, now, {
    ...(sys?.sample ?? {}),
    ctrRunning: docker ? containers.filter((c) => c.state !== 'e').length : null,
    ctrBad: docker ? containers.filter((c) => c.state === 'u' || c.state === 'x').length : null,
  });

  // Activity. Logins and site incidents are rebuilt from their own records each run rather than stored twice.
  const containerIps = new Set(containers.flatMap((c) => c.ips ?? []));
  st.restartNoted ??= {};
  const activity = diffActivity(st.lastSnapshot, snap, { now, noted: st.restartNoted });
  const openKey = (s) => (s?.open ?? []).join(',');
  if (homeScan && homeScan !== st.homeScan && openKey(homeScan) !== openKey(st.homeScan)) {
    activity.push(
      homeScan.open.length
        ? { t: now, kind: 'crit', title: `Home IP has ${homeScan.open.length} open port${homeScan.open.length === 1 ? '' : 's'}`, detail: `${homeScan.open.join(', ')} · scanned from the dedi`, area: 'Home' }
        : { t: now, kind: 'good', title: 'Nothing open on your home IP', detail: `${homeScan.scanned} ports checked from the dedi`, area: 'Home' },
    );
  }
  snap.activity = [...(await readJsonl(P.activity, { since: now - 7 * 86_400_000, max: 80 })), ...activity, ...loginActivity(ssh.logins.filter((l) => l.t > now - 7 * 86_400_000), { containerIps, homeIp: probe?.publicIp }), ...(sites?.events ?? [])]
    .sort((a, b) => a.t - b.t)
    .slice(-80);

  // Findings and pushes
  const { findings } = computeFindings({ snap, probe, devices, decisions, now });
  const alertState = await readJson(P.alertState, EMPTY_ALERT_STATE);
  const plan = planAlerts(findings, alertState, settings, now);
  const log = [];
  const click = process.env.DASH_ORIGIN || null;
  for (const m of alertMessages(plan.send, { click })) {
    const r = await notify(m, { dryRun });
    log.push({ t: now, title: m.title, message: m.message, priority: m.priority, sent: r.sent, error: r.error ?? (dryRun ? 'dry run' : r.sent ? null : 'NTFY_TOPIC not set') });
  }
  if ((requests.testPushAt ?? 0) > (st.handledTestAt ?? 0)) {
    st.handledTestAt = requests.testPushAt;
    const m = { title: 'Night Watch: test push', message: 'Pushes from the dashboard reach this device.', priority: 3, tags: ['white_check_mark'], ...(click ? { click } : {}) };
    const r = await notify(m, { dryRun });
    log.push({ t: now, title: m.title, message: m.message, priority: 3, test: true, sent: r.sent, error: r.error ?? (dryRun ? 'dry run' : r.sent ? null : 'NTFY_TOPIC not set') });
  }

  stepDone('findings', tFindings)();

  // Persist
  st.lastRunMs = Date.now() - t0;
  st.sys = sys?.carry ?? st.sys;
  st.docker = docker?.carry ?? st.docker;
  st.unhealthySince = since;
  st.ssh = ssh;
  st.updates = updates;
  st.homeScan = homeScan;
  st.sites = sites;
  st.lastSnapshot = { t: now, docker: snap.docker && { containers: containers.map(({ name, label, project, state, restartCount, startedAt, exitCode, healthOutput }) => ({ name, label, project, state, restartCount, startedAt, exitCode, healthOutput })) }, security: { updates, reboot }, system: snap.system && { info: { uptimeS: snap.system.info.uptimeS } } };

  await writeJson(P.snapshot, snap);
  await writeJson(P.series, series);
  await appendJsonl(P.activity, activity);
  await appendJsonl(P.alertLog, log);
  await writeJson(P.alertState, plan.state);
  await writeJson(P.collectorState, st);
  if (new Date(now).getMinutes() === 7) {
    await pruneJsonl(P.activity, 30 * 86_400_000, now);
    await pruneJsonl(P.alertLog, 90 * 86_400_000, now);
  }

  // What this run found, for the Live page. Changes and pushes first, then the run summary.
  for (const a of activity) say({ ...a, type: 'activity', t: Date.now() });
  for (const l of log) say({ ...l, type: 'push', t: Date.now() });
  const rows = sites?.ranges?.['1h']?.rows ?? [];
  const bad = containers.filter((c) => c.state === 'u' || c.state === 'x');
  say({
    type: 'run',
    phase: 'end',
    no,
    ms: Date.now() - t0,
    steps: timing,
    sum: {
      sys: sys ? { cpu: sys.sample.cpu, mem: sys.sample.mem, disk: sys.sample.disk, load: sys.sample.load } : null,
      docker: docker ? { n: containers.length, running: containers.filter((c) => c.state !== 'e').length, bad: bad.slice(0, 4).map((c) => c.label ?? c.name), badN: bad.length } : null,
      security: {
        listening: listening?.length ?? null,
        accounts: accounts ? accounts.filter((a) => !/^(nologin|false|sync|halt|shutdown)$/.test(a.shell)).length : null,
        keys: accounts ? accounts.reduce((n, a) => n + a.keys.length, 0) : null,
        ufw: firewall?.installed ? Boolean(firewall.active) : null,
        fail2ban: fail2ban ? Boolean(fail2ban.active) : null,
        sshFails: journal?.ok ? journal.events.filter((e) => e.kind === 'fail').length : null,
      },
      updates: updates ? { total: updates.total, security: updates.security } : null,
      sites: rows.length ? { n: rows.length, up: rows.filter((r) => !r.down).length } : null,
      findings: { open: findings.length, pushed: log.filter((l) => !l.test && l.sent).length },
      errors: errors.slice(0, 6),
    },
  });
  await live.flush();
  return { snap, findings, log };
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('run.mjs')) {
  const started = Date.now();
  collect(started)
    .then(({ snap, findings, log }) => {
      if (args.has('--print')) {
        const c = snap.docker?.containers ?? [];
        console.log(`collected in ${Date.now() - started} ms`);
        console.log(`system: cpu ${snap.system?.sample?.cpu?.toFixed?.(1) ?? '?'}% mem ${snap.system?.sample?.mem?.toFixed?.(1) ?? '?'}% disk ${snap.system?.sample?.disk ?? '?'}%`);
        console.log(`docker: ${c.length} containers, ${c.filter((x) => x.state === 'u').length} unhealthy, ${c.filter((x) => x.state === 'x').length} restarting`);
        console.log(`security: ${snap.security.accounts?.length ?? '?'} accounts, ${snap.security.listening?.length ?? '?'} listening sockets, ${snap.security.updates?.security ?? '?'} security updates, ${snap.security.ssh.fail24h} failed SSH in 24 h`);
        console.log(`findings: ${findings.map((f) => `[${f.sev}] ${f.title}`).join('\n          ') || 'none'}`);
        console.log(`pushes: ${log.length}`);
      }
      if (errors.length) console.error(`partial: ${errors.join('; ')}`);
    })
    .catch((e) => {
      console.error(e);
      process.exitCode = 1;
    });
}
