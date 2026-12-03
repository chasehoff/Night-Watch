// Pure: everything the dashboard shows for one range, built from the collector snapshot, the home probe,
// the device registry and the user's decisions.
import { computeFindings, ringCounts, acceptedItems, deviceKnown, ALERT_CATEGORIES, DEFAULT_SETTINGS, keyId } from '../lib/findings.mjs';
import { RANGES, pickRange, emptySeries } from '../lib/series.mjs';
import { ONLINE_MS } from './probe.mjs';
import { buildClients } from '../lib/clients.mjs';

const HOUR = 3600_000;
const STATE_ORDER = { x: 0, u: 1, s: 2, e: 3, r: 4, h: 5 };
const ipNum = (ip) => (ip ?? '').split('.').reduce((a, n) => a * 256 + Number(n), 0);

export function buildView({
  snap = null,
  series = null,
  probe = null,
  probeSeries = null,
  devices = {},
  decisions = {},
  settings = DEFAULT_SETTINGS,
  alertLog = [],
  webActivity = [],
  account = {},
  range = '24h',
  now = Date.now(),
}) {
  const R = RANGES[range] ? range : '24h';
  const { findings, checks, ports } = computeFindings({ snap, probe, devices, decisions, now });
  const open = findings.filter((f) => f.sev !== 'confirm');
  const sec = snap?.security ?? {};
  const containers = (snap?.docker?.containers ?? []).map(({ ips, nets, refs, ...c }) => c).sort((a, b) => STATE_ORDER[a.state] - STATE_ORDER[b.state] || a.label.localeCompare(b.label));
  const ds = pickRange(series ?? emptySeries(), R, ['cpu', 'mem', 'memGB', 'netIn', 'netOut', 'load', 'disk', 'ctrBad'], now);
  const ps = pickRange(probeSeries ?? emptySeries(), R, ['lat', 'gw', 'loss', 'online'], now);
  const stale = !snap || now - snap.t > 5 * 60_000;

  // ---------- home ----------
  const probeOnline = Boolean(probe && now - probe.receivedAt < Math.max(3 * 60_000, (probe.intervalSec ?? 60) * 3000));
  const devList = Object.values(devices ?? {})
    .map((d) => {
      const known = deviceKnown(d, { accepted: {}, ...decisions });
      return {
        mac: d.mac,
        ip: d.ip,
        name: d.name ?? (d.router ? 'Router' : d.self ? `${probe?.host ?? 'This PC'} (probe)` : null),
        icon: d.icon ?? (d.router ? 'router' : d.self ? 'monitor' : d.privateMac ? 'smartphone' : 'circle-help'),
        hostname: d.hostname ?? null,
        online: now - d.lastSeen < ONLINE_MS,
        firstSeen: d.firstSeen,
        lastSeen: d.lastSeen,
        privateMac: Boolean(d.privateMac),
        ports: d.ports ?? [],
        router: Boolean(d.router),
        self: Boolean(d.self),
        notMine: Boolean(d.notMine),
        named: Boolean(d.name),
        isNew: !known && !d.notMine && decisions.devicesConfirmedAt != null,
      };
    })
    .sort((a, b) => Number(b.router) - Number(a.router) || ipNum(a.ip) - ipNum(b.ip));
  const startOfDay = new Date(now).setHours(0, 0, 0, 0);
  const home = {
    probe: probe ? { ...probe, online: probeOnline } : null,
    devices: devList,
    online: devList.filter((d) => d.online).length,
    newToday: decisions.devicesConfirmedAt != null ? devList.filter((d) => d.firstSeen >= startOfDay && d.firstSeen > decisions.devicesConfirmedAt).length : 0,
    series: ps,
  };

  // ---------- dedi ----------
  const counts = { h: 0, r: 0, s: 0, u: 0, x: 0, e: 0 };
  for (const c of containers) counts[c.state] = (counts[c.state] ?? 0) + 1;
  const cpuVals = ds.cpu.filter((v) => v != null);
  const activity = [...(snap?.activity ?? []), ...webActivity].sort((a, b) => b.t - a.t).slice(0, 80);
  const dedi = {
    info: snap?.system?.info ?? null,
    sample: snap?.system?.sample ?? null,
    series: ds,
    peakCpu: cpuVals.length ? Math.max(...cpuVals) : null,
    containers,
    counts,
    hidden: snap?.docker?.hidden ?? 0,
    docker: snap?.docker?.version ?? null,
    deploys: activity.filter((a) => a.kind === 'info' && a.area === 'Dedi' && a.t >= now - RANGES[R].span).map((a) => ({ t: a.t, title: a.title })),
  };

  // ---------- security ----------
  const failMap = new Map((sec.ssh?.failHours ?? []).map((h) => [h.t, h.n]));
  const end = Math.floor(now / HOUR) * HOUR;
  const failHours24 = Array.from({ length: 24 }, (_, i) => {
    const t = end - (23 - i) * HOUR;
    return { t, n: failMap.get(t) ?? 0 };
  });
  const ipOwner = new Map();
  for (const c of snap?.docker?.containers ?? []) for (const ip of c.ips ?? []) ipOwner.set(ip, c.label);
  const knownIps = new Set(sec.ssh?.knownIps ?? []);
  const loginGroups = (sec.ssh?.loginGroups ?? []).map((g) => ({
    ...g,
    label: ipOwner.has(g.ip) ? `${ipOwner.get(g.ip)} (container)` : g.ip === probe?.publicIp ? 'Home' : knownIps.has(g.ip) ? 'Seen before' : decisions.accepted?.[`login:${g.ip}`] ? 'Accepted' : 'New place',
    fresh: !ipOwner.has(g.ip) && g.ip !== probe?.publicIp && !knownIps.has(g.ip) && !decisions.accepted?.[`login:${g.ip}`],
  }));
  const confirmedKeys = new Set(decisions.keys ?? []);
  const confirmedAccounts = decisions.accounts ? new Set(decisions.accounts) : null;
  const security = {
    ports,
    dediHost: snap?.system?.info?.ip ?? null,
    dediScan: probe?.dediScan ?? null,
    homeScan: snap?.homeScan ?? null,
    homeIp: probe?.publicIp ?? null,
    ssh: { fail24h: sec.ssh?.fail24h ?? 0, failHours24, loginGroups, passwordOff: sec.sshd ? sec.sshd.passwordAuth === 'no' : null },
    accounts: (sec.accounts ?? []).map((a) => ({
      ...a,
      confirmed: confirmedAccounts ? confirmedAccounts.has(a.user) : null,
      keys: a.keys.map((k) => ({ ...k, id: keyId(a.user, k.fingerprint), confirmed: decisions.keys ? confirmedKeys.has(keyId(a.user, k.fingerprint)) : null })),
    })),
    updates: sec.updates ?? null,
    reboot: sec.reboot ?? null,
    sshd: sec.sshd ?? null,
    firewall: sec.firewall ? { installed: sec.firewall.installed, active: sec.firewall.active, defaultIncoming: sec.firewall.defaultIncoming, allow: sec.firewall.allow } : null,
    fail2ban: sec.fail2ban ?? null,
    baselineAt: snap?.baseline?.t ?? null,
  };

  // ---------- sites ----------
  const sr = snap?.sites?.ranges?.[R] ?? null;
  const rows = sr?.rows ?? [];
  const sites = {
    slowMs: snap?.sites?.slowMs ?? 3000,
    count: snap?.sites?.count ?? rows.length,
    rows,
    latency: sr?.latency ?? [],
    builtAt: sr?.builtAt ?? null,
    error: snap?.sites?.error ?? null,
    up: rows.filter((r) => !r.down).length,
    down: rows.filter((r) => r.down).length,
    slow: rows.filter((r) => r.slow && !r.down).length,
    fastest: rows.filter((r) => !r.down && r.lastMs != null).reduce((m, r) => Math.min(m, r.lastMs), Infinity),
  };
  if (sites.fastest === Infinity) sites.fastest = null;

  // ---------- clients ----------
  const clients = buildClients({ snap, findings, activity, decisions, now });

  // ---------- status orbs ----------
  const orbs = {
    home: !probe
      ? { tone: 'mute', label: 'No probe yet', sub: 'Install the probe' }
      : !probeOnline
        ? { tone: 'warn', label: 'Probe offline', sub: `${home.devices.length} devices` }
        : open.some((f) => f.scope === 'Home' && (f.sev === 'crit' || f.sev === 'serious'))
          ? { tone: 'serious', label: 'Check it', sub: `${home.online} devices` }
          : open.some((f) => f.scope === 'Home')
            ? { tone: 'warn', label: 'Check it', sub: `${home.online} devices` }
            : { tone: 'good', label: 'Online', sub: `${home.online} devices` },
    dedi: stale
      ? { tone: 'crit', label: 'Not reporting', sub: snap ? `${containers.length} containers` : 'No data yet' }
      : counts.x
        ? { tone: 'serious', label: 'Degraded', sub: `${containers.length} containers` }
        : counts.u
          ? { tone: 'warn', label: 'Degraded', sub: `${containers.length} containers` }
          : { tone: 'good', label: 'Healthy', sub: `${containers.length} containers` },
    sites: !rows.length
      ? { tone: 'mute', label: 'No data', sub: snap?.sites?.error ? 'Site config unreadable' : 'Waiting' }
      : sites.down
        ? { tone: 'crit', label: `${sites.down} down`, sub: `${sites.count} sites` }
        : sites.slow
          ? { tone: 'warn', label: `${sites.slow} slow`, sub: `${sites.count} sites` }
          : { tone: 'good', label: 'All up', sub: `${sites.count} sites` },
  };

  const accepted = acceptedItems({ accepted: {}, ...decisions }, devices);
  return {
    now,
    range: R,
    step: ds.step,
    user: account.user ?? null,
    collector: { t: snap?.t ?? null, stale, errors: snap?.errors ?? [] },
    push: snap?.push ?? null,
    counts: { open: open.length, security: open.filter((f) => f.area === 'security').length, confirm: findings.length - open.length, accepted: accepted.length },
    findings,
    checks,
    ring: ringCounts(checks),
    orbs,
    home,
    dedi,
    security,
    sites,
    clients,
    activity,
    accepted,
    alerts: {
      settings: { ...DEFAULT_SETTINGS, ...settings, push: { ...DEFAULT_SETTINGS.push, ...settings?.push }, categories: { ...DEFAULT_SETTINGS.categories, ...settings?.categories }, quiet: { ...DEFAULT_SETTINGS.quiet, ...settings?.quiet } },
      categories: ALERT_CATEGORIES,
      log: [...alertLog].sort((a, b) => b.t - a.t).slice(0, 60),
    },
    account,
  };
}
