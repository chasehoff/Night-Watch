import { errCode } from './util.mjs';

const MAX_BYTES = 3800; // ntfy turns longer messages into attachments

export function truncate(text, max = MAX_BYTES) {
  const buf = Buffer.from(text, 'utf8');
  if (buf.length <= max) return text;
  const cut = buf.subarray(0, max - 20).toString('utf8').replace(/�+$/, '');
  return `${cut}\n… (truncated)`;
}

function indent(text) {
  return text
    .split('\n')
    .map((l) => `    ${l}`)
    .join('\n');
}

/**
 * Publish one message to ntfy (JSON publish to the server root).
 * In dry-run, or when NTFY_TOPIC is unset, the message is printed instead.
 * Never throws; one retry on failure.
 */
export async function notify(msg, { dryRun = false, env = process.env, fetchImpl = fetch, log = console, retryDelayMs = 2000 } = {}) {
  const server = (env.NTFY_SERVER || 'https://ntfy.sh').replace(/\/+$/, '');
  const topic = env.NTFY_TOPIC;
  const payload = {
    topic,
    title: msg.title,
    message: truncate(msg.message ?? ''),
    priority: msg.priority ?? 3,
    tags: msg.tags ?? [],
    ...(msg.click ? { click: msg.click } : {}),
  };

  if (dryRun || !topic) {
    const why = dryRun ? '[dry-run]' : '[NTFY_TOPIC not set]';
    log.log(`${why} push (priority ${payload.priority}): ${payload.title}\n${indent(payload.message)}`);
    return { sent: false };
  }

  const headers = { 'content-type': 'application/json' };
  if (env.NTFY_TOKEN) headers.authorization = `Bearer ${env.NTFY_TOKEN}`;

  let last;
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const res = await fetchImpl(`${server}/`, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(15_000),
      });
      if (res.ok) return { sent: true };
      last = `HTTP ${res.status} ${(await res.text().catch(() => '')).slice(0, 200)}`;
    } catch (e) {
      last = errCode(e);
    }
    if (attempt === 1) await new Promise((r) => setTimeout(r, retryDelayMs));
  }
  log.error(`ntfy publish failed for "${payload.title}": ${last}`);
  return { sent: false, error: last };
}
