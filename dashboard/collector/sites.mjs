// Reads the site monitor's files (sites.json, state.json, history) and builds rows for every range.
import { readFile, readdir } from 'node:fs/promises';
import { normalizeConfig } from '../../src/context.mjs';
import { readHistory, readEvents } from '../../src/history.mjs';
import { readJson } from '../../src/state.mjs';
import { RANGES, pickRange } from '../lib/series.mjs';
import { buildSiteRows, sitesLatencySeries, siteActivity } from '../lib/sites.mjs';

/**
 * @param cache  previous result; 7d and 30d are rebuilt at most every 15 minutes
 */
export async function collectSites({ configPath, dataDir, hostIp, now = Date.now(), cache = null }) {
  let cfg;
  let raw;
  try {
    raw = JSON.parse(await readFile(configPath, 'utf8'));
    cfg = normalizeConfig(raw);
  } catch (e) {
    return { error: `site config: ${e.message}`, ranges: {} };
  }
  const state = await readJson(`${dataDir}/state.json`, { sites: {} });
  const slowMs = cfg.defaults.slowMs ?? 3000;
  const ranges = { ...(cache?.ranges ?? {}) };
  const stale = (r) => !ranges[r] || now - (ranges[r].builtAt ?? 0) > (r === '7d' || r === '30d' ? 15 * 60_000 : 0);

  const need = Object.keys(RANGES).filter(stale);
  if (need.length) {
    const longest = Math.max(...need.map((r) => RANGES[r].span));
    const records = await readHistory(dataDir, now - longest, now);
    for (const r of need) {
      const span = RANGES[r].span;
      const inRange = records.filter((x) => x.t >= now - span);
      const grid = pickRange({}, r, [], now);
      ranges[r] = {
        builtAt: now,
        rows: buildSiteRows(cfg.sites, state, inRange, { range: r, now, slowMs, hostIp }),
        latency: sitesLatencySeries(inRange, grid),
      };
    }
  }
  const sitesById = new Map(cfg.sites.map((s) => [s.id, s]));
  const events = siteActivity(await readEvents(dataDir, now - 7 * 86_400_000, now), sitesById);
  return { slowMs, ranges, events, count: cfg.sites.filter((s) => !s.paused).length, clients: clientGroups(raw, cfg), expiry: await latestExpiry(dataDir, cfg.defaults) };
}

const strings = (a, max = 60) => (Array.isArray(a) ? a.filter((x) => typeof x === 'string' && x).slice(0, max) : []);

/** Who each site belongs to, plus the dashboard's grouping of Coolify projects into clients (Clients page). */
export function clientGroups(raw, cfg) {
  const kinds = new Set(['client', 'game', 'infra']);
  return {
    groups: (raw.clients ?? []).map((c) => ({
      name: String(c.name),
      kind: kinds.has(c.kind) ? c.kind : 'client',
      projects: strings(c.projects),
      domains: strings(c.domains).map((d) => d.toLowerCase()),
    })),
    sites: cfg.sites.map((s) => ({ id: s.id, name: s.name, client: s.client, domain: s.domain, paused: s.paused, pages: s.pages.length, hosts:[...new Set(s.pages.map((p) => new URL(p.url).hostname.toLowerCase()))] })),
  };
}

/** Certificate and domain expiry from the newest daily report (the daily run checks them once a day). */
export async function latestExpiry(dataDir, defaults = {}) {
  const dir = `${dataDir}/reports`;
  let day = null;
  try {
    day = (await readdir(dir)).filter((f) => /^\d{4}-\d\d-\d\d\.json$/.test(f)).sort().at(-1) ?? null;
  } catch {
    /* no reports yet */
  }
  const rep = day ? await readJson(`${dir}/${day}`, null) : null;
  return {
    day: day ? day.slice(0, 10) : null,
    certWarnDays: defaults.certWarnDays ?? 14,
    domainWarnDays: defaults.domainWarnDays ?? 30,
    tls: (rep?.raw?.tls ?? []).filter((x) => x?.host).map((x) => ({ host: String(x.host).toLowerCase(), validTo: x.validTo ?? null, issuer: typeof x.issuer === 'string' ? x.issuer.slice(0, 60) : null, ok: x.ok !== false })),
    domains: (rep?.raw?.domains ?? []).filter((x) => x?.domain).map((x) => ({ domain: String(x.domain).toLowerCase(), expiresAt: x.expiresAt ?? null, registrar: typeof x.registrar === 'string' ? x.registrar.slice(0, 60) : null })),
  };
}
