import { fetchFollow } from './http.mjs';
import { USER_AGENT, errCode } from '../util.mjs';

export function parseGeneratorVersion(html) {
  const m =
    /<meta[^>]+name=["']generator["'][^>]+content=["']WordPress\s+([\d.]+)/i.exec(html) ??
    /<meta[^>]+content=["']WordPress\s+([\d.]+)["'][^>]+name=["']generator["']/i.exec(html);
  return m ? m[1] : null;
}

export function parseFeedVersion(xml) {
  const m = /<generator>https?:\/\/wordpress\.org\/\?v=([\d.]+)<\/generator>/i.exec(xml);
  return m ? m[1] : null;
}

/** -1 if a < b, 0 if equal, 1 if a > b ("6.4" == "6.4.0"). */
export function compareVersions(a, b) {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}

export async function latestWordPress({ fetchImpl = fetch, timeoutMs = 15_000 } = {}) {
  try {
    const res = await fetchImpl('https://api.wordpress.org/core/version-check/1.7/', {
      headers: { 'user-agent': USER_AGENT },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return null;
    const data = await res.json();
    return data.offers?.[0]?.current ?? null;
  } catch {
    return null;
  }
}

/**
 * WordPress core version from public signals (generator meta, then the feed).
 * A hidden version is reported as exposed: false, which is fine.
 */
export async function checkWordPress(site, latest, { timeoutMs = 10_000 } = {}) {
  try {
    const home = await fetchFollow(site.pages[0].url, { timeoutMs });
    let version = home.error ? null : parseGeneratorVersion(home.body ?? '');
    if (!version) {
      const feed = await fetchFollow(new URL('/feed/', site.pages[0].url).toString(), { timeoutMs });
      if (!feed.error && feed.status === 200) version = parseFeedVersion(feed.body ?? '');
    }
    return {
      site: site.id,
      version,
      latest,
      exposed: Boolean(version),
      behind: version && latest ? compareVersions(version, latest) < 0 : null,
    };
  } catch (e) {
    return { site: site.id, version: null, latest, exposed: false, behind: null, error: errCode(e) };
  }
}
