import { errCode } from './util.mjs';

/**
 * Ping a healthchecks.io-style URL so a silent monitor gets noticed.
 * kind 'ok' pings the URL; 'fail' pings URL/fail. The body is kept as the
 * ping's log line. Never throws.
 */
export async function pingHeartbeat(kind, { url, dryRun = false, body = '', fetchImpl = fetch, log = console } = {}) {
  if (!url) return;
  const target = kind === 'fail' ? `${url.replace(/\/+$/, '')}/fail` : url;
  if (dryRun) {
    log.log(`[dry-run] heartbeat ${kind}: ${body}`);
    return;
  }
  try {
    await fetchImpl(target, { method: 'POST', body: body.slice(0, 10_000), signal: AbortSignal.timeout(10_000) });
  } catch (e) {
    log.error(`Heartbeat ping failed: ${errCode(e)}`);
  }
}
