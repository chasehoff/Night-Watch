import { checkPage } from './checks/http.mjs';
import { checkWebSocket } from './checks/ws.mjs';
import { resolveHost } from './checks/net.mjs';
import { siteErrorText } from './alerts.mjs';

/**
 * Run every fast check for one site in parallel. The site is up only when
 * all of its pages and its WebSocket (if any) pass. `ip` is the first
 * IPv4 address of the first page's host, used to group server outages.
 */
export async function checkSite(site, defaults) {
  const opts = { timeoutMs: defaults.timeoutMs };
  const host = new URL(site.pages[0].url).hostname;
  const [dns, ...checks] = await Promise.all([
    resolveHost(host),
    ...site.pages.map((p) => checkPage(p, opts)),
    ...(site.websocket ? [checkWebSocket(site.websocket, opts)] : []),
  ]);
  const ok = checks.every((c) => c.ok);
  return {
    site,
    ok,
    ms: checks[0].ms,
    ip: dns.addresses[0] ?? checks.find((c) => c.ip)?.ip ?? null,
    checks,
    error: ok ? null : siteErrorText({ site, checks }, opts),
  };
}
