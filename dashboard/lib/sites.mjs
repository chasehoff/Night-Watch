// Client-site rows for the dashboard, built from the site monitor's history records { t, s, ok, ms }.
import { RANGES } from './series.mjs';

const median = (xs) => {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : Math.round((s[m - 1] + s[m]) / 2);
};

/**
 * Split one site's records into `n` equal buckets ending at `end`.
 * Each bucket is 'nd' (no data), 'dn' (a check failed), 'sl' (median above slowMs) or 'ok'.
 */
export function siteBuckets(records, { start, end, n = 48, slowMs = 3000 }) {
  const step = (end - start) / n;
  const groups = Array.from({ length: n }, () => []);
  for (const r of records) {
    const i = Math.floor((r.t - start) / step);
    if (i >= 0 && i < n) groups[i].push(r);
  }
  return groups.map((g) => {
    if (!g.length) return 'nd';
    if (g.some((r) => !r.ok)) return 'dn';
    const m = median(g.map((r) => r.ms).filter(Number.isFinite));
    return m != null && m > slowMs ? 'sl' : 'ok';
  });
}

/**
 * @param sites   normalized sites from sites.json (id, name, pages, paused)
 * @param state   the site monitor's state.json
 * @param records history records covering at least the range
 */
export function buildSiteRows(sites, state, records, { range = '24h', now = Date.now(), slowMs = 3000, hostIp = null } = {}) {
  const span = (RANGES[range] ?? RANGES['24h']).span;
  const start = now - span;
  const bySite = new Map();
  for (const r of records) {
    if (r.t < start || r.t > now) continue;
    if (!bySite.has(r.s)) bySite.set(r.s, []);
    bySite.get(r.s).push(r);
  }
  const rows = sites
    .filter((s) => !s.paused)
    .map((s) => {
      const recs = bySite.get(s.id) ?? [];
      const st = state?.sites?.[s.id] ?? {};
      const okMs = recs.filter((r) => r.ok && Number.isFinite(r.ms));
      const last = recs.at(-1);
      const lastMs = last?.ok ? last.ms : (st.recentMs?.at(-1) ?? null);
      return {
        id: s.id,
        name: s.name,
        url: s.pages?.[0]?.url ?? null,
        status: st.status ?? 'unknown',
        down: st.status === 'down',
        lastMs,
        slow: lastMs != null && lastMs > slowMs,
        uptimePct: recs.length ? Math.round((recs.filter((r) => r.ok).length / recs.length) * 10_000) / 100 : null,
        p50Ms: median(okMs.map((r) => r.ms)),
        checks: recs.length,
        ip: st.ip ?? null,
        onHost: hostIp && st.ip ? st.ip === hostIp : null,
        bars: siteBuckets(recs, { start, end: now, n: 48, slowMs }),
        lastCheckAt: st.lastCheckAt ?? last?.t ?? null,
      };
    });
  return rows;
}

/** Median response across all sites, one value per bucket of the chart grid (for the KPI sparkline). */
export function sitesLatencySeries(records, grid) {
  const { t, step } = grid;
  const groups = t.map(() => []);
  for (const r of records) {
    if (!r.ok || !Number.isFinite(r.ms)) continue;
    const i = Math.floor((r.t - t[0]) / step);
    if (i >= 0 && i < t.length) groups[i].push(r.ms);
  }
  return groups.map((g) => median(g));
}

/** Notable site events for the activity feed: incidents from events.jsonl and slow runs. */
export function siteActivity(events, sitesById) {
  return events
    .filter((e) => e.type === 'down' || e.type === 'recovered')
    .map((e) => ({
      t: e.t,
      kind: e.type === 'down' ? 'crit' : 'good',
      title: `${sitesById.get(e.siteId)?.name ?? e.site ?? 'A site'} ${e.type === 'down' ? 'went down' : 'recovered'}`,
      detail: e.error ? String(e.error).slice(0, 120) : 'Site checks',
      area: 'Sites',
      siteId: e.siteId ?? null,
    }));
}
