#!/usr/bin/env node
// Once a day: slow checks (certificates, domain expiry, security headers,
// WordPress versions), a 24-hour summary, and Claude's digest push.
import { join } from 'node:path';
import { loadContext } from './context.mjs';
import { checkTls } from './checks/tls.mjs';
import { checkDomain } from './checks/domain.mjs';
import { checkHeaders } from './checks/headers.mjs';
import { latestWordPress, checkWordPress } from './checks/wordpress.mjs';
import { readState, readJson, writeJson, markOnce, pruneNotified } from './state.mjs';
import { readHistory, readEvents, pruneHistory } from './history.mjs';
import { buildSummary, fallbackDigest, trackFindings } from './digest.mjs';
import { domainAlert } from './alerts.mjs';
import { notify } from './notify.mjs';
import { pingHeartbeat } from './heartbeat.mjs';
import { pool, localDay } from './util.mjs';

const DAY_MS = 86_400_000;

function uniqueHosts(sites) {
  const hosts = new Set();
  for (const s of sites) {
    for (const p of s.pages) if (p.url.startsWith('https:')) hosts.add(new URL(p.url).hostname);
    if (s.websocket?.url.startsWith('wss:')) hosts.add(new URL(s.websocket.url).hostname);
  }
  return [...hosts];
}

async function digestText(summary, ctx) {
  if (ctx.noAi || !process.env.ANTHROPIC_API_KEY) {
    console.log('Digest written without Claude (no ANTHROPIC_API_KEY, or AI turned off).');
    return { text: fallbackDigest(summary), by: 'fallback' };
  }
  try {
    const ai = await import('./ai.mjs');
    const text = await ai.writeDigest(summary);
    if (text) return { text, by: 'claude' };
  } catch (e) {
    console.error(`Digest: ${e.message}`);
  }
  return { text: fallbackDigest(summary), by: 'fallback' };
}

async function main(ctx) {
  const { defaults, dryRun, dataDir } = ctx;
  const now = Date.now();
  const day = localDay(now);
  const active = ctx.sites.filter((s) => !s.paused);
  const opts = { timeoutMs: defaults.timeoutMs };

  const dailyPath = join(dataDir, 'daily-state.json');
  const daily = await readJson(dailyPath, { notified: {}, findings: {} });
  const state = await readState(ctx.statePath); // read-only here; run-checks owns it

  const wpSites = active.filter((s) => s.wordpress);
  const [tls, domains, headers, wpLatest] = await Promise.all([
    pool(uniqueHosts(active), 4, (h) => checkTls(h, opts)),
    pool([...new Set(active.map((s) => s.domain).filter(Boolean))], 2, (d) => checkDomain(d)),
    pool(active, 4, (s) => checkHeaders(s, opts)),
    wpSites.length ? latestWordPress() : null,
  ]);
  const wordpress = await pool(wpSites, 3, (s) => checkWordPress(s, wpLatest, opts));

  const fixedFindings = trackFindings(daily.findings, headers, day);
  const [records, events] = await Promise.all([readHistory(dataDir, now - DAY_MS, now), readEvents(dataDir, now - DAY_MS, now)]);

  const summary = buildSummary({
    now,
    sites: ctx.sites,
    records,
    events,
    state,
    tls,
    domains,
    headers,
    wordpress,
    findingsSeen: daily.findings,
    fixedFindings,
    defaults,
  });
  if (ctx.printSummary) console.log(JSON.stringify(summary, null, 2));

  for (const d of domains) {
    if (d.daysLeft != null && d.daysLeft <= defaults.domainWarnDays && markOnce(daily, `domain:${d.domain}`, day)) {
      await notify(domainAlert(d.domain, d), { dryRun });
    }
  }

  const { text, by } = await digestText(summary, ctx);
  const urgent = summary.actionItems.some((i) => i.severity === 'critical' || i.severity === 'high');
  const needsAction = summary.actionItems.some((i) => i.new !== false);
  const dateLabel = new Date(now).toLocaleDateString('en-US', { weekday: 'short', month: 'short', day: 'numeric' });
  await notify(
    {
      title: `Night Watch daily · ${dateLabel}`,
      message: text,
      priority: urgent ? 4 : needsAction ? 3 : 2,
      tags: [urgent ? 'warning' : needsAction ? 'clipboard' : 'white_check_mark'],
    },
    { dryRun },
  );

  await writeJson(join(dataDir, 'reports', `${day}.json`), { summary, digest: text, writtenBy: by, raw: { tls, domains, headers, wordpress } });
  pruneNotified(daily, now);
  await writeJson(dailyPath, daily);
  const removed = await pruneHistory(dataDir, defaults.historyDays, now);
  if (removed) console.log(`Pruned ${removed} history file(s) older than ${defaults.historyDays} days.`);

  await pingHeartbeat('ok', { url: process.env.HC_DAILY_PING_URL, dryRun, body: `digest by ${by}, ${summary.actionItems.length} action items` });
}

let ctx;
try {
  ctx = await loadContext();
  await main(ctx);
} catch (e) {
  console.error(e.stack ?? e);
  await pingHeartbeat('fail', { url: process.env.HC_DAILY_PING_URL, dryRun: ctx?.dryRun, body: String(e.stack ?? e) });
  process.exitCode = 1;
}
