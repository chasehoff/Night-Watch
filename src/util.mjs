export const USER_AGENT = 'night-watch/0.1 (uptime monitor)';

/** A short, stable code for a network or runtime error. */
export function errCode(e) {
  if (!e) return 'UNKNOWN';
  if (e.code) return String(e.code);
  if (e.name === 'TimeoutError' || e.name === 'AbortError') return 'TIMEOUT';
  return e.message || String(e);
}

/** Run fn over items with at most `limit` in flight; results keep input order. */
export async function pool(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
    while (next < items.length) {
      const idx = next++;
      out[idx] = await fn(items[idx], idx);
    }
  });
  await Promise.all(workers);
  return out;
}

/** YYYY-MM-DD in the server's local time zone. */
export function localDay(t = Date.now()) {
  return new Date(t).toLocaleDateString('en-CA');
}

export function fmtDuration(ms) {
  const min = Math.max(1, Math.round(ms / 60000));
  if (min < 60) return `${min} min`;
  const h = Math.floor(min / 60);
  const rest = min % 60;
  if (h < 48) return rest ? `${h} h ${rest} min` : `${h} h`;
  return `${Math.round(h / 24)} days`;
}

export function fmtTime(t) {
  return new Date(t).toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' });
}

export function fmtDate(t) {
  return new Date(t).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
}

export function fmtDateTime(t) {
  return new Date(t).toLocaleString('en-US', { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
}

export function daysUntil(dateLike, now = Date.now()) {
  return Math.floor((new Date(dateLike).getTime() - now) / 86_400_000);
}

export function round1(n) {
  return Math.round(n * 10) / 10;
}

/** "in 12 days", "today", "expired 3 days ago". */
export function daysText(d) {
  if (d < 0) return `expired ${-d} day${d === -1 ? '' : 's'} ago`;
  if (d === 0) return 'today';
  return `in ${d} day${d === 1 ? '' : 's'}`;
}

/**
 * Best guess at the registrable domain of a hostname, for RDAP lookups.
 * Handles two-part suffixes such as co.uk; set "domain" in sites.json
 * when the guess is wrong.
 */
export function guessRegistrableDomain(host) {
  const labels = host.toLowerCase().replace(/\.$/, '').split('.');
  if (labels.length <= 2) return labels.join('.');
  const [sld, tld] = labels.slice(-2);
  const twoPart = tld.length === 2 && ['co', 'com', 'net', 'org', 'gov', 'edu', 'ac'].includes(sld);
  return labels.slice(twoPart ? -3 : -2).join('.');
}
