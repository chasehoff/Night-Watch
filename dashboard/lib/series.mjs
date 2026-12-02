// Rolling time series kept as JSON: one-minute samples for a day, 15-minute averages for a month.
// Every sample is { t, ...numbers }. Missing or non-numeric values are simply left out.

export const MIN = 60_000;
export const Q = 15 * MIN;
export const DAY = 24 * 60 * MIN;

export const RANGES = {
  '1h': { span: 60 * MIN, step: MIN, src: 'fine' },
  '24h': { span: DAY, step: 10 * MIN, src: 'fine' },
  '7d': { span: 7 * DAY, step: 60 * MIN, src: 'coarse' },
  '30d': { span: 30 * DAY, step: 4 * 60 * MIN, src: 'coarse' },
};

export const emptySeries = () => ({ fine: [], coarse: [] });

const numeric = (values) => {
  const out = {};
  for (const [k, v] of Object.entries(values)) if (typeof v === 'number' && Number.isFinite(v)) out[k] = Math.round(v * 100) / 100;
  return out;
};

/** Add one sample. Mutates and returns the store. */
export function addSample(store, t, values, { fineKeep = DAY, coarseKeep = 30 * DAY } = {}) {
  store.fine ??= [];
  store.coarse ??= [];
  const v = numeric(values);
  if (!Object.keys(v).length) return store;
  store.fine.push({ t, ...v });
  while (store.fine.length && store.fine[0].t < t - fineKeep) store.fine.shift();

  const bucket = Math.floor(t / Q) * Q;
  const last = store.coarse.at(-1);
  if (last && last.t === bucket) {
    // running mean per key; n counts samples per key
    last.n ??= {};
    for (const [k, x] of Object.entries(v)) {
      const n = last.n[k] ?? (k in last ? 1 : 0);
      last[k] = n ? Math.round(((last[k] * n + x) / (n + 1)) * 100) / 100 : x;
      last.n[k] = n + 1;
    }
  } else {
    store.coarse.push({ t: bucket, ...v, n: Object.fromEntries(Object.keys(v).map((k) => [k, 1])) });
  }
  while (store.coarse.length && store.coarse[0].t < t - coarseKeep) store.coarse.shift();
  return store;
}

/**
 * Samples for a range on a fixed grid, oldest first. Each key gets an array the
 * length of `t`, with null where there was no data. Buckets average their samples.
 */
export function pickRange(store, range, keys, now = Date.now()) {
  const r = RANGES[range] ?? RANGES['24h'];
  const src = store?.[r.src] ?? [];
  const end = Math.floor(now / r.step) * r.step;
  const start = end - r.span + r.step;
  const n = Math.round(r.span / r.step);
  const t = Array.from({ length: n }, (_, i) => start + i * r.step);
  const sum = Object.fromEntries(keys.map((k) => [k, new Array(n).fill(0)]));
  const cnt = Object.fromEntries(keys.map((k) => [k, new Array(n).fill(0)]));
  for (const s of src) {
    const i = Math.floor((s.t - start) / r.step);
    if (i < 0 || i >= n) continue;
    for (const k of keys) {
      if (typeof s[k] !== 'number') continue;
      sum[k][i] += s[k];
      cnt[k][i] += 1;
    }
  }
  const out = { range, step: r.step, t };
  for (const k of keys) out[k] = sum[k].map((x, i) => (cnt[k][i] ? Math.round((x / cnt[k][i]) * 100) / 100 : null));
  return out;
}

/** Latest sample that has `key`, or null. */
export function latest(store, key) {
  for (let i = (store?.fine?.length ?? 0) - 1; i >= 0; i--) if (typeof store.fine[i][key] === 'number') return store.fine[i];
  return null;
}

/** Hour-bucketed counter (e.g. failed SSH attempts), kept for `keepMs`. */
export function bumpHourly(map, t, by = 1, keepMs = 30 * DAY) {
  const h = String(Math.floor(t / (60 * MIN)) * 60 * MIN);
  map[h] = (map[h] ?? 0) + by;
  const cutoff = t - keepMs;
  for (const k of Object.keys(map)) if (Number(k) < cutoff) delete map[k];
  return map;
}

/** Hourly counts for the last `hours` hours (oldest first), with zeros for empty hours. */
export function hourlyWindow(map, hours, now = Date.now()) {
  const end = Math.floor(now / (60 * MIN)) * 60 * MIN;
  return Array.from({ length: hours }, (_, i) => {
    const t = end - (hours - 1 - i) * 60 * MIN;
    return { t, n: map?.[String(t)] ?? 0 };
  });
}
