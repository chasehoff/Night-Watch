import { appendFile, mkdir, readFile, readdir, rename, unlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { localDay } from './util.mjs';

const DAY_FILE = /^\d{4}-\d{2}-\d{2}\.jsonl$/;
const histDir = (dataDir) => join(dataDir, 'history');

/** Append one line per site for this run to history/YYYY-MM-DD.jsonl. */
export async function appendHistory(dataDir, records, t = Date.now()) {
  if (!records.length) return;
  await mkdir(histDir(dataDir), { recursive: true });
  await appendFile(join(histDir(dataDir), `${localDay(t)}.jsonl`), records.map((r) => JSON.stringify(r)).join('\n') + '\n');
}

/**
 * Progress of the run in flight, for the dashboard's Live page: live.jsonl holds a start line, then one line per
 * site as it finishes. Each run replaces the file, so it stays tiny.
 */
export async function startLiveRun(dataDir, n, t = Date.now()) {
  await mkdir(dataDir, { recursive: true });
  const path = join(dataDir, 'live.jsonl');
  await writeFile(`${path}.tmp`, JSON.stringify({ t, run: t, n }) + '\n');
  await rename(`${path}.tmp`, path);
}

export function appendLiveRun(dataDir, record) {
  return appendFile(join(dataDir, 'live.jsonl'), JSON.stringify(record) + '\n');
}

/** Incident opens and closes, kept indefinitely (they are small). */
export async function appendEvents(dataDir, events) {
  if (!events.length) return;
  await mkdir(dataDir, { recursive: true });
  await appendFile(join(dataDir, 'events.jsonl'), events.map((e) => JSON.stringify(e)).join('\n') + '\n');
}

async function readJsonl(path) {
  let text;
  try {
    text = await readFile(path, 'utf8');
  } catch (e) {
    if (e.code === 'ENOENT') return [];
    throw e;
  }
  const out = [];
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    try {
      out.push(JSON.parse(line));
    } catch {
      // a half-written last line after a crash; skip it
    }
  }
  return out;
}

async function listDayFiles(dataDir) {
  try {
    return (await readdir(histDir(dataDir))).filter((f) => DAY_FILE.test(f)).sort();
  } catch (e) {
    if (e.code === 'ENOENT') return [];
    throw e;
  }
}

export async function readHistory(dataDir, since, until = Date.now()) {
  const lo = localDay(since);
  const hi = localDay(until);
  const out = [];
  for (const f of await listDayFiles(dataDir)) {
    const day = f.slice(0, 10);
    if (day < lo || day > hi) continue;
    for (const r of await readJsonl(join(histDir(dataDir), f))) if (r.t >= since && r.t <= until) out.push(r);
  }
  return out;
}

export async function readEvents(dataDir, since, until = Date.now()) {
  return (await readJsonl(join(dataDir, 'events.jsonl'))).filter((e) => e.t >= since && e.t <= until);
}

/** Nearest-rank percentile of an ascending array. */
export function percentile(sorted, p) {
  if (!sorted.length) return null;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

/** Uptime and latency for one site's history records. Latency counts successful checks only. */
export function siteStats(records) {
  const checks = records.length;
  const ok = records.filter((r) => r.ok);
  const ms = ok
    .map((r) => r.ms)
    .filter(Number.isFinite)
    .sort((a, b) => a - b);
  return {
    checks,
    failed: checks - ok.length,
    uptimePct: checks ? Math.round((ok.length / checks) * 10_000) / 100 : null,
    p50Ms: percentile(ms, 50),
    p95Ms: percentile(ms, 95),
    maxMs: ms.length ? ms[ms.length - 1] : null,
  };
}

/** Delete day files older than keepDays. Returns how many were removed. */
export async function pruneHistory(dataDir, keepDays, now = Date.now()) {
  const cutoff = localDay(now - keepDays * 86_400_000);
  let removed = 0;
  for (const f of await listDayFiles(dataDir)) {
    if (f.slice(0, 10) < cutoff) {
      await unlink(join(histDir(dataDir), f));
      removed++;
    }
  }
  return removed;
}
