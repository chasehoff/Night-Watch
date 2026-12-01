import { resolveHost, tcpProbe } from './checks/net.mjs';
import { checkTls } from './checks/tls.mjs';
import { describeCheck } from './alerts.mjs';

/**
 * Extra facts about a failing site, gathered right after the alert goes
 * out, for Claude's triage. Body text from the site is included as-is and
 * must be treated as untrusted data.
 */
export async function gatherDiagnostics(result, allResults, siteState, defaults) {
  const failing = result.checks.find((c) => !c.ok) ?? result.checks[0];
  const host = new URL(failing.url).hostname;
  const [dns, tcp443, tcp80, tls] = await Promise.all([
    resolveHost(host),
    tcpProbe(host, 443, 5000),
    tcpProbe(host, 80, 5000),
    checkTls(host, { timeoutMs: 8000 }),
  ]);

  return {
    site: {
      name: result.site.name,
      client: result.site.client,
      pages: result.site.pages.map((p) => p.url),
      websocket: result.site.websocket?.url ?? null,
    },
    failingSince: siteState?.firstFailAt ? new Date(siteState.firstFailAt).toISOString() : null,
    consecutiveFailures: siteState?.fails ?? null,
    checks: result.checks.map((c) => ({
      kind: c.kind,
      url: c.url,
      ok: c.ok,
      status: c.status,
      ms: c.ms,
      problem: c.ok ? null : describeCheck(c, defaults),
      finalUrl: c.finalUrl,
      redirects: c.redirects,
      responseHeaders: c.headers ?? null,
      bodyStart: c.bodySnippet ?? null,
    })),
    dns: { host, ...dns },
    tcp: { port443: tcp443, port80: tcp80 },
    tls,
    sameServer: result.ip
      ? allResults.filter((o) => o !== result && o.ip === result.ip).map((o) => ({ site: o.site.name, ok: o.ok, problem: o.error }))
      : [],
    otherSites: { up: allResults.filter((o) => o !== result && o.ok).length, total: allResults.length - 1 },
    monitorNote: 'All checks run from one VPS separate from the hosting server.',
  };
}
