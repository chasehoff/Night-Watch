// Builds the compact 24-hour summary that Claude turns into the daily
// push, plus a plain-text fallback used when Claude is unavailable.
import { siteStats, percentile } from './history.mjs';
import { fmtDuration, fmtTime, fmtDateTime, localDay } from './util.mjs';

const RANK = { critical: 0, high: 1, medium: 2, low: 3 };
// Half an hour of successful checks before the 24 h median can call a site
// slow. After a fresh install one cold-cache run would otherwise decide it.
const MIN_SLOW_SAMPLES = 6;

function hostsOf(site) {
  const hosts = site.pages.map((p) => new URL(p.url).hostname);
  if (site.websocket) hosts.push(new URL(site.websocket.url).hostname);
  return [...new Set(hosts)];
}

/**
 * Update first-seen dates for header findings and report which are new
 * today and which disappeared. Mutates `seen` ({siteId: {findingId: day}}).
 */
export function trackFindings(seen, headerResults, day) {
  const fixed = [];
  for (const h of headerResults) {
    if (!h.ok) continue; // a failed fetch says nothing about what was fixed
    const prev = seen[h.site] ?? {};
    const now = {};
    for (const f of h.findings) now[f.id] = prev[f.id] ?? day;
    for (const id of Object.keys(prev)) if (!(id in now)) fixed.push({ site: h.site, id });
    seen[h.site] = now;
  }
  return fixed;
}

/**
 * Everything the digest needs, in one small object.
 * Inputs are already-collected results; this function does no I/O.
 */
export function buildSummary({ now, sites, records, events, state, tls, domains, headers, wordpress, findingsSeen, fixedFindings = [], defaults }) {
  const day = localDay(now);
  const recordsBySite = new Map();
  for (const r of records) {
    if (!recordsBySite.has(r.s)) recordsBySite.set(r.s, []);
    recordsBySite.get(r.s).push(r);
  }
  const tlsByHost = new Map(tls.map((t) => [t.host, t]));
  const domainBy = new Map(domains.map((d) => [d.domain, d]));
  const headersBy = new Map(headers.map((h) => [h.site, h]));
  const wpBy = new Map(wordpress.map((w) => [w.site, w]));

  const actionItems = [];
  const notes = [];
  const clients = new Map();
  const act = (severity, site, text, extra = {}) => actionItems.push({ severity, site: site.name, client: site.client, text, ...extra });

  for (const site of sites) {
    if (!clients.has(site.client)) clients.set(site.client, { name: site.client, sites: [] });
    const entry = { name: site.name };
    clients.get(site.client).sites.push(entry);

    if (site.paused) {
      entry.paused = true;
      continue;
    }

    const st = siteStats(recordsBySite.get(site.id) ?? []);
    Object.assign(entry, { uptimePct: st.uptimePct, checks: st.checks, p50Ms: st.p50Ms, p95Ms: st.p95Ms });

    const incidents = events
      .filter((e) => e.siteId === site.id && e.type === 'recovered')
      .map((e) => ({ started: fmtTime(e.openedAt), lasted: fmtDuration(e.durationMs), cause: e.error }));
    if (incidents.length) entry.incidents = incidents;

    const s = state.sites?.[site.id];
    if (s?.incident) {
      entry.down = { since: fmtDateTime(s.incident.openedAt), for: fmtDuration(now - s.incident.openedAt), cause: s.incident.error };
      act('critical', site, `down for ${entry.down.for}: ${entry.down.cause}`);
    }

    if (st.p50Ms != null && st.checks - st.failed >= MIN_SLOW_SAMPLES && st.p50Ms > defaults.slowMs) {
      entry.slow = true;
      act('low', site, `slow: median response ${st.p50Ms} ms over 24 h (threshold ${defaults.slowMs} ms)`);
    } else {
      const recent = (s?.recentMs ?? []).filter(Number.isFinite).sort((a, b) => a - b);
      const med = percentile(recent, 50);
      if (recent.length === 3 && med > defaults.slowMs) {
        entry.slow = true;
        act('low', site, `slow right now: median ${med} ms over the last 3 checks`);
      }
    }

    // Certificates: the soonest-expiring host for this site.
    const certs = hostsOf(site)
      .map((h) => tlsByHost.get(h))
      .filter(Boolean);
    const soonest = certs.filter((c) => c.daysLeft != null).sort((a, b) => a.daysLeft - b.daysLeft)[0];
    if (soonest) {
      entry.certDaysLeft = soonest.daysLeft;
      if (soonest.daysLeft <= defaults.certWarnDays) act('high', site, `TLS certificate for ${soonest.host} expires in ${soonest.daysLeft} days`);
      else if (soonest.daysLeft <= defaults.certDigestDays) act('medium', site, `TLS certificate for ${soonest.host} expires in ${soonest.daysLeft} days; renewal should happen soon`);
    }
    for (const c of certs) {
      if (c.daysLeft != null && c.authorized === false) act('high', site, `TLS certificate for ${c.host} is not trusted: ${c.authError}`);
      else if (c.error) notes.push(`${site.name}: TLS check for ${c.host} failed (${c.error})`);
    }

    if (site.domain) {
      const d = domainBy.get(site.domain);
      if (d?.daysLeft != null) {
        entry.domainDaysLeft = d.daysLeft;
        if (d.daysLeft <= defaults.domainWarnDays) act(d.daysLeft <= 14 ? 'high' : 'medium', site, `domain ${site.domain} expires in ${d.daysLeft} days`);
      } else if (d && !d.ok) {
        notes.push(`${site.domain}: domain expiry lookup failed (${d.error})`);
      }
    }

    const h = headersBy.get(site.id);
    if (h?.ok) {
      const seen = findingsSeen[site.id] ?? {};
      for (const f of h.findings.filter((x) => x.severity === 'warn')) {
        const since = seen[f.id] ?? day;
        act('medium', site, f.message, { new: since === day, since });
      }
      const info = h.findings.filter((x) => x.severity === 'info').length;
      if (info) entry.minorHeaderNotes = info;
    } else if (h && !h.ok) {
      notes.push(`${site.name}: header check failed (${h.error})`);
    }

    const wp = wpBy.get(site.id);
    if (wp) {
      entry.wordpress = wp.version ?? 'version hidden';
      if (wp.behind) act('medium', site, `WordPress ${wp.version} is behind ${wp.latest}; update core`);
    }
  }

  for (const f of fixedFindings) {
    const site = sites.find((s) => s.id === f.site);
    if (site) notes.push(`${site.name}: header issue "${f.id}" is fixed`);
  }

  actionItems.sort((a, b) => RANK[a.severity] - RANK[b.severity]);
  return { date: day, window: 'last 24 hours', actionItems, clients: [...clients.values()], notes };
}

/** Deterministic digest for when Claude is unavailable or turned off. */
export function fallbackDigest(summary) {
  const lines = [];
  const items = summary.actionItems;
  const fresh = items.filter((i) => i.new !== false);
  const old = items.filter((i) => i.new === false);
  if (!items.length) lines.push('Nothing needs action.');
  else {
    for (const i of fresh) lines.push(`• ${i.site}: ${i.text}`);
    if (old.length) lines.push(`Still open: ${old.map((i) => `${i.site} (${i.text.split(/[.;(]/)[0].trim()})`).join(', ')}`);
  }
  lines.push('');
  for (const c of summary.clients) {
    const live = c.sites.filter((s) => !s.paused);
    const up = live.filter((s) => !s.down).length;
    const uptimes = live.map((s) => s.uptimePct).filter((u) => u != null);
    const low = uptimes.length ? Math.min(...uptimes) : null;
    const incidents = live.reduce((n, s) => n + (s.incidents?.length ?? 0), 0);
    let line = `${c.name}: ${up}/${live.length} up`;
    if (low != null) line += `, uptime ${low === 100 ? '100%' : `${low}% lowest`}`;
    if (incidents) line += `, ${incidents} incident${incidents > 1 ? 's' : ''}`;
    if (c.sites.length > live.length) line += `, ${c.sites.length - live.length} paused`;
    lines.push(line);
  }
  if (summary.notes.length) lines.push('', ...summary.notes.map((n) => `Note: ${n}`));
  return lines.join('\n').trim();
}
