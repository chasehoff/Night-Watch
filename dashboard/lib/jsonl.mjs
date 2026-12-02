import { appendFile, mkdir, readFile, writeFile, rename } from 'node:fs/promises';
import { dirname } from 'node:path';

export async function appendJsonl(path, records) {
  if (!records.length) return;
  await mkdir(dirname(path), { recursive: true });
  await appendFile(path, records.map((r) => JSON.stringify(r)).join('\n') + '\n');
}

/** Records with t >= since, newest last, at most `max`. A half-written last line is skipped. */
export async function readJsonl(path, { since = 0, max = 500 } = {}) {
  let text;
  try {
    text = await readFile(path, 'utf8');
  } catch (e) {
    if (e.code === 'ENOENT') return [];
    throw e;
  }
  const out = [];
  for (const line of text.split('\n')) {
    if (!line) continue;
    try {
      const r = JSON.parse(line);
      if ((r.t ?? 0) >= since) out.push(r);
    } catch {
      /* partial line */
    }
  }
  return out.slice(-max);
}

/** Keep only records newer than `keepMs`; rewrites the file atomically when something was dropped. */
export async function pruneJsonl(path, keepMs, now = Date.now()) {
  const all = await readJsonl(path, { max: Infinity });
  const kept = all.filter((r) => (r.t ?? 0) >= now - keepMs);
  if (kept.length === all.length) return 0;
  const tmp = `${path}.${process.pid}.tmp`;
  await writeFile(tmp, kept.map((r) => JSON.stringify(r)).join('\n') + (kept.length ? '\n' : ''));
  await rename(tmp, path);
  return all.length - kept.length;
}
