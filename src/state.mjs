import { readFile, writeFile, rename, mkdir } from 'node:fs/promises';
import { dirname } from 'node:path';
import { localDay } from './util.mjs';

/** Read a JSON file; a missing file gives `fallback`, a corrupt one is set aside. */
export async function readJson(path, fallback) {
  let text;
  try {
    text = await readFile(path, 'utf8');
  } catch (e) {
    if (e.code === 'ENOENT') return structuredClone(fallback);
    throw e;
  }
  try {
    return { ...structuredClone(fallback), ...JSON.parse(text) };
  } catch {
    const aside = `${path}.corrupt-${Date.now()}`;
    await rename(path, aside);
    console.error(`${path} was not valid JSON; moved it to ${aside} and started fresh.`);
    return structuredClone(fallback);
  }
}

/** Write JSON atomically: temp file in the same directory, then rename. */
export async function writeJson(path, value) {
  await mkdir(dirname(path), { recursive: true });
  const tmp = `${path}.${process.pid}.tmp`;
  await writeFile(tmp, JSON.stringify(value, null, 2) + '\n');
  await rename(tmp, path);
}

export const EMPTY_STATE = { version: 1, sites: {}, notified: {} };

export const readState = (path) => readJson(path, EMPTY_STATE);
export const writeState = (path, state) => writeJson(path, state);

/**
 * Pure state transition for one site after one check run.
 *
 * - A failure only opens an incident after `threshold` failures in a row.
 *   The incident's openedAt is the first failure, not the run that
 *   crossed the threshold.
 * - While an incident is open, further failures produce no event.
 * - The first success after an incident closes it with a 'recovered' event.
 */
export function step(prev, result, now, threshold = 2) {
  const p = prev ?? { status: 'unknown', fails: 0, firstFailAt: null, incident: null };

  if (result.ok) {
    const next = { status: 'up', fails: 0, firstFailAt: null, incident: null, lastOkAt: now, lastCheckAt: now };
    if (!p.incident) return { state: next, event: null };
    return {
      state: next,
      event: { type: 'recovered', openedAt: p.incident.openedAt, durationMs: now - p.incident.openedAt, error: p.incident.error },
    };
  }

  const fails = (p.fails ?? 0) + 1;
  const firstFailAt = p.firstFailAt ?? now;
  const base = { ...p, fails, firstFailAt, lastCheckAt: now, lastError: result.error ?? null };

  if (p.incident) return { state: { ...base, status: 'down' }, event: null };
  if (fails >= threshold) {
    const incident = { openedAt: firstFailAt, error: result.error ?? null };
    return { state: { ...base, status: 'down', incident }, event: { type: 'down', openedAt: firstFailAt, error: incident.error } };
  }
  return { state: { ...base, status: 'failing' }, event: null };
}

/** True the first time `key` is seen on `day`; records it so later calls that day return false. */
export function markOnce(state, key, day) {
  state.notified ??= {};
  if (state.notified[key] === day) return false;
  state.notified[key] = day;
  return true;
}

/** Forget once-a-day markers older than a week. */
export function pruneNotified(state, now = Date.now()) {
  const cutoff = localDay(now - 7 * 86_400_000);
  for (const [k, d] of Object.entries(state.notified ?? {})) if (d < cutoff) delete state.notified[k];
}
