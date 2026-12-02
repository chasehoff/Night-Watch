// Reads the site monitor's files (sites.json, state.json, history) and builds rows for every range.
import { readFile } from 'node:fs/promises';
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
  try {
    cfg = normalizeConfig(JSON.parse(await readFile(configPath, 'utf8')));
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
  return { slowMs, ranges, events, count: cfg.sites.filter((s) => !s.paused).length };
}
