// Docker Engine API over the unix socket. Read-only: list, inspect, and log tails for broken containers.
import http from 'node:http';
import { pool } from '../../src/util.mjs';

const SOCKET = process.env.DOCKER_SOCKET || '/var/run/docker.sock';

function get(path, { raw = false, timeoutMs = 8000 } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ socketPath: SOCKET, path, method: 'GET', timeout: timeoutMs }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const body = Buffer.concat(chunks);
        if (res.statusCode >= 400) return reject(new Error(`docker ${path}: HTTP ${res.statusCode}`));
        if (raw) return resolve(body);
        try {
          resolve(JSON.parse(body.toString('utf8')));
        } catch (e) {
          reject(e);
        }
      });
    });
    req.on('timeout', () => req.destroy(new Error('docker socket timeout')));
    req.on('error', reject);
    req.end();
  });
}

/** Docker's multiplexed log stream (8-byte frame headers) -> text lines. */
export function demuxLogs(buf) {
  const lines = [];
  let i = 0;
  if (buf.length >= 8 && buf[0] <= 2 && buf[1] === 0 && buf[2] === 0 && buf[3] === 0) {
    while (i + 8 <= buf.length) {
      const len = buf.readUInt32BE(i + 4);
      lines.push(buf.subarray(i + 8, i + 8 + len).toString('utf8'));
      i += 8 + len;
    }
  } else {
    lines.push(buf.toString('utf8')); // TTY containers: plain text
  }
  return lines
    .join('')
    .split('\n')
    .map((l) => l.replace(/\x1b\[[0-9;]*m/g, '').trimEnd())
    .filter(Boolean);
}

/** One-letter state used by the UI grid: h healthy, r running without a health check, s starting, u unhealthy, x restarting, e exited. */
export function containerState(c) {
  const st = c.State?.Status ?? c.State;
  if (st === 'restarting' || (st === 'running' && c.restartsRecent)) return 'x';
  if (st !== 'running') return 'e';
  const h = c.State?.Health?.Status;
  if (h === 'healthy') return 'h';
  if (h === 'unhealthy') return 'u';
  if (h === 'starting') return 's';
  return 'r';
}

const short = (name) => name.replace(/^\//, '');

/** Friendly label: Coolify resource + service when present, else the container name. */
export function friendlyName(labels = {}, name) {
  // Coolify appends its 24-character resource id to generated names ("repo-branch-o12oalwcs808vz3f8u3b3uv6")
  const res = (labels['coolify.resourceName'] || labels['coolify.serviceName'] || '').replace(/-[a-z0-9]{24}$/, '');
  const svc = labels['com.docker.compose.service'];
  if (res && svc && svc !== res) return `${res} · ${svc}`;
  if (res) return res;
  return name;
}

const HEX_ID = /^[0-9a-f]{12}(?:[0-9a-f]{52})?$/;

/**
 * The DNS names a container answers to on each network (compose service names and aliases),
 * minus its own container name and id, which are unique on the host and can't clash.
 */
export function networkNames(ins, name) {
  const self = name.toLowerCase();
  const out = [];
  for (const [net, n] of Object.entries(ins?.NetworkSettings?.Networks ?? {})) {
    const names = new Set();
    for (const a of [...(n?.Aliases ?? []), ...(n?.DNSNames ?? [])]) {
      const x = String(a).toLowerCase();
      if (x && x !== self && !HEX_ID.test(x)) names.add(x);
    }
    if (names.size) out.push({ net, names: [...names].sort() });
  }
  return out;
}

const URL_HOST = /\b[a-z][a-z0-9+.-]*:\/\/(?:[^\s@/]*@)?([a-z0-9_][a-z0-9_-]*)(?=[:/?#,\s]|$)/gi;
const HOST_KEY = /(?:HOST|HOSTNAME|SERVER|ADDR|ADDRESS|UPSTREAM|BACKEND)S?$/i;
const BARE_HOST = /^([a-z0-9_][a-z0-9_-]*)(?::\d+)?$/i;

/**
 * Single-label hostnames a container's environment points at ("http://api:3000", DB_HOST=postgres).
 * Callers keep only the ones that are real container names, so no other env text is ever stored.
 */
export function envHosts(env = []) {
  const out = new Set();
  for (const e of env ?? []) {
    const i = e.indexOf('=');
    if (i < 1) continue;
    const key = e.slice(0, i);
    const val = e.slice(i + 1);
    for (const m of val.matchAll(URL_HOST)) out.add(m[1].toLowerCase());
    if (HOST_KEY.test(key)) {
      for (const part of val.split(/[,\s]+/)) {
        const m = BARE_HOST.exec(part);
        if (m) out.add(m[1].toLowerCase());
      }
    }
  }
  return out;
}

/**
 * @param prev  Map-like object { id: { restartCount, startedAt } } from the last run
 */
/**
 * Exited containers worth showing: ones that failed, aren't replaced by a running copy, and are under a week old.
 * Coolify leaves every finished one-shot job and old deploy behind, which would otherwise swamp the grid.
 */
export function keepContainer(c, runningLabels, now = Date.now()) {
  if (c.State === 'created') return false; // created but never started
  if (c.State !== 'exited' && c.State !== 'dead') return true;
  const code = Number(/Exited \((-?\d+)\)/.exec(c.Status ?? '')?.[1] ?? 1);
  if (code === 0 || code === 143) return false; // finished, or stopped on purpose (SIGTERM)
  const label = friendlyName(c.Labels, short(c.Names?.[0] ?? ''));
  return !runningLabels.has(label) && now - c.Created * 1000 < 7 * 86_400_000;
}

export async function collectDocker(prev = {}, { logTail = 30 } = {}) {
  const all = await get('/containers/json?all=1');
  const runningLabels = new Set(all.filter((c) => c.State === 'running' || c.State === 'restarting').map((c) => friendlyName(c.Labels, short(c.Names?.[0] ?? ''))));
  const list = all.filter((c) => keepContainer(c, runningLabels));
  const inspected = await pool(list, 8, (c) => get(`/containers/${c.Id}/json`).catch(() => null));
  const now = Date.now();
  const containers = [];
  for (let i = 0; i < list.length; i++) {
    const c = list[i];
    const ins = inspected[i];
    const name = short(c.Names?.[0] ?? c.Id.slice(0, 12));
    const restartCount = ins?.RestartCount ?? 0;
    const p = prev[c.Id];
    const restartsRecent = p ? restartCount > p.restartCount : false;
    const row = {
      id: c.Id.slice(0, 12),
      name,
      label: friendlyName(c.Labels, name),
      project: c.Labels?.['coolify.projectName'] || c.Labels?.['com.docker.compose.project'] || null,
      image: c.Image?.replace(/@sha256:.*/, ''),
      created: c.Created * 1000,
      startedAt: ins?.State?.StartedAt ? Date.parse(ins.State.StartedAt) : null,
      exitCode: ins?.State?.ExitCode ?? null,
      restartCount,
      restartsRecent,
      health: ins?.State?.Health?.Status ?? null,
      healthOutput: ins?.State?.Health?.Log?.at(-1)?.Output?.trim().slice(0, 600) || null,
      unhealthySince: null,
      ports: (c.Ports ?? []).filter((x) => x.PublicPort).map((x) => ({ ip: x.IP || '0.0.0.0', port: x.PublicPort, to: x.PrivatePort ?? null, proto: x.Type })),
      ips: Object.values(c.NetworkSettings?.Networks ?? {}).map((n) => n.IPAddress).filter(Boolean),
      nets: networkNames(ins, name),
      refs: envHosts(ins?.Config?.Env),
      state: null,
    };
    row.state = containerState({ State: ins?.State ?? c.State, restartsRecent });
    if (row.state === 'u') {
      // FailingStreak x the health-check interval approximates how long it has been unhealthy
      const streak = ins?.State?.Health?.FailingStreak ?? 0;
      const intervalMs = ins?.Config?.Healthcheck?.Interval ? ins.Config.Healthcheck.Interval / 1e6 : 30_000;
      row.unhealthySince = Math.max(row.startedAt ?? 0, now - streak * intervalMs);
    }
    containers.push(row);
  }
  // Keep only env hostnames that are container names or aliases, so nothing else from env is stored
  const known = new Set(containers.flatMap((c) => [c.name.toLowerCase(), ...c.nets.flatMap((n) => n.names)]));
  for (const c of containers) c.refs = [...c.refs].filter((h) => known.has(h)).sort();

  // Log tails only for containers that need a look.
  const broken = containers.filter((c) => c.state === 'x' || c.state === 'u');
  await pool(broken, 4, async (c) => {
    try {
      const buf = await get(`/containers/${c.id}/logs?stdout=1&stderr=1&tail=${logTail}&timestamps=0`, { raw: true });
      c.logs = demuxLogs(buf).slice(-logTail).map((l) => l.slice(0, 400));
    } catch {
      c.logs = null;
    }
  });

  const carry = Object.fromEntries(list.map((c, i) => [c.Id, { restartCount: inspected[i]?.RestartCount ?? 0 }]));
  return { containers, carry, hidden: all.length - list.length, t: now, npmData: npmDataDir(list, inspected) };
}

/**
 * The host folder Nginx Proxy Manager keeps its config in (mounted at /data), for reading its routes.
 * Matched by image, container name or compose project: a locally rebuilt image no longer says what it is.
 */
export function npmDataDir(list, inspected) {
  const NPM = /nginx-proxy-manager/i;
  for (let i = 0; i < list.length; i++) {
    const c = list[i];
    const npm = NPM.test(c.Image ?? '') || (c.Names ?? []).some((n) => NPM.test(n)) || NPM.test(c.Labels?.['com.docker.compose.project'] ?? '');
    if (!npm || c.State !== 'running') continue;
    const m = (inspected[i]?.Mounts ?? []).find((x) => x.Destination === '/data' && x.Source);
    if (m) return m.Source;
  }
  return null;
}

export async function dockerVersion() {
  try {
    const v = await get('/version');
    return { version: v.Version, api: v.ApiVersion };
  } catch {
    return null;
  }
}
