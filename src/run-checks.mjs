#!/usr/bin/env node
// Fast checks, every 5 minutes: pages, WebSocket, TLS expiry from the live
// connection. Sends down/recovered pushes on state changes, then asks
// Claude for a triage note on new incidents.
import { loadContext } from './context.mjs';
import { checkSite } from './site-check.mjs';
import { internetReachable } from './checks/net.mjs';
import { readState, writeState, step, markOnce, pruneNotified } from './state.mjs';
import { buildAlerts, certAlert, describeCheck } from './alerts.mjs';
import { notify } from './notify.mjs';
import { appendHistory, appendEvents, startLiveRun, appendLiveRun } from './history.mjs';
import { gatherDiagnostics } from './diagnose.mjs';
import { pingHeartbeat } from './heartbeat.mjs';
import { pool, localDay } from './util.mjs';

const MAX_TRIAGE_PER_RUN = 3;

function printResults(results, { dryRun, defaults }) {
  for (const r of results) {
    const mark = r.ok ? 'up  ' : 'FAIL';
    const ms = r.ok ? `${r.ms} ms` : '';
    console.log(`${mark}  ${r.site.name.padEnd(30)} ${ms.padStart(8)}  ${r.ip ?? ''}${r.ok ? '' : `  ${r.error}`}`);
    if (!dryRun) continue;
    for (const c of r.checks) {
      const tls = c.tls ? `  cert ${c.tls.daysLeft}d` : '';
      const status = c.status ?? '---';
      const why = c.ok ? '' : `  (${describeCheck(c, defaults)})`;
      console.log(`        ${String(status).padEnd(4)} ${String(c.ms).padStart(5)} ms  ${c.kind.padEnd(4)} ${c.url}${tls}${why}`);
    }
  }
}

function expiringCerts(results, warnDays) {
  const seen = new Map();
  for (const r of results) {
    for (const c of r.checks) {
      if (c.tls?.daysLeft == null || c.tls.daysLeft > warnDays) continue;
      const host = new URL(c.finalUrl ?? c.url).hostname;
      if (!seen.has(host)) seen.set(host, c.tls);
    }
  }
  return [...seen].map(([host, tls]) => ({ host, tls }));
}

async function triage(downAlerts, results, state, ctx) {
  if (ctx.noAi || !process.env.ANTHROPIC_API_KEY) {
    console.log('Triage skipped (no ANTHROPIC_API_KEY, or AI turned off).');
    return;
  }
  let ai;
  try {
    ai = await import('./ai.mjs');
  } catch (e) {
    console.error(`Triage unavailable: ${e.message}`);
    return;
  }
  const byId = new Map(results.map((r) => [r.site.id, r]));
  await Promise.all(
    downAlerts.slice(0, MAX_TRIAGE_PER_RUN).map(async (alert) => {
      const r = byId.get(alert.siteIds[0]);
      const diag = await gatherDiagnostics(r, results, state.sites[r.site.id], ctx.defaults);
      const text = await ai.triageIncident(diag);
      if (!text) return;
      await notify(
        { title: `Triage: ${alert.label}`, message: text, priority: 3, tags: ['mag'], click: alert.click },
        { dryRun: ctx.dryRun },
      );
    }),
  );
}

async function main(ctx) {
  const { defaults, dryRun } = ctx;
  const state = await readState(ctx.statePath);
  const active = ctx.sites.filter((s) => !s.paused);

  // The dashboard's Live page shows each site as it finishes. Best effort: it never holds up or fails a run.
  const live = dryRun ? null : ctx.dataDir;
  if (live) await startLiveRun(live, active.length).catch(() => {});
  const results = await pool(active, defaults.concurrency, async (s) => {
    const r = await checkSite(s, defaults);
    if (live) await appendLiveRun(live, { t: Date.now(), s: s.id, ok: r.ok, ms: r.ms, ...(r.ok ? {} : { e: r.error }) }).catch(() => {});
    return r;
  });
  const now = Date.now();
  printResults(results, ctx);

  if (results.length && results.every((r) => !r.ok) && !(await internetReachable())) {
    const msg = 'Every site failed and this server cannot reach 1.1.1.1 or 8.8.8.8 either. Treating it as a local network outage: no state change, no alerts.';
    console.error(msg);
    await pingHeartbeat('fail', { url: process.env.HC_PING_URL, dryRun, body: msg });
    process.exitCode = 2;
    return;
  }

  const events = [];
  for (const r of results) {
    const prev = state.sites[r.site.id];
    const { state: next, event } = step(prev, r, now, defaults.failThreshold);
    next.recentMs = [...(prev?.recentMs ?? []), r.ok ? r.ms : null].slice(-3);
    next.ip = r.ip;
    state.sites[r.site.id] = next;
    if (event) events.push({ t: now, ...event, siteId: r.site.id, ip: r.ip });
  }
  const configured = new Set(ctx.sites.map((s) => s.id));
  for (const id of Object.keys(state.sites)) if (!configured.has(id)) delete state.sites[id];

  // Raw alerts first; nothing below may delay them.
  const sitesById = new Map(ctx.sites.map((s) => [s.id, s]));
  const alerts = buildAlerts(events, sitesById);
  for (const a of alerts) await notify(a, { dryRun });

  const day = localDay(now);
  for (const { host, tls } of expiringCerts(results, defaults.certWarnDays)) {
    if (markOnce(state, `cert:${host}`, day)) await notify(certAlert(host, tls), { dryRun });
  }
  pruneNotified(state, now);

  await writeState(ctx.statePath, state);
  await appendHistory(
    ctx.dataDir,
    results.map((r) => ({ t: now, s: r.site.id, ok: r.ok, ms: r.ms, ...(r.ok ? {} : { e: r.error }) })),
    now,
  );
  await appendEvents(
    ctx.dataDir,
    events.map((e) => ({ ...e, site: sitesById.get(e.siteId)?.name })),
  );

  // The heartbeat covers the checks themselves, so it goes out before triage.
  const failing = results.filter((r) => !r.ok).length;
  await pingHeartbeat('ok', {
    url: process.env.HC_PING_URL,
    dryRun,
    body: `${results.length - failing} up, ${failing} failing, ${events.length} state changes`,
  });

  const downAlerts = alerts.filter((a) => a.kind === 'down');
  if (downAlerts.length) await triage(downAlerts, results, state, ctx);
}

let ctx;
try {
  ctx = await loadContext();
  await main(ctx);
} catch (e) {
  console.error(e.stack ?? e);
  await pingHeartbeat('fail', { url: process.env.HC_PING_URL, dryRun: ctx?.dryRun, body: String(e.stack ?? e) });
  process.exitCode = 1;
}
