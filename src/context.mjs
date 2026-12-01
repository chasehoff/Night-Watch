import { readFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { resolve, join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { guessRegistrableDomain } from './util.mjs';

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

export const DEFAULTS = {
  timeoutMs: 10_000,
  failThreshold: 2,
  slowMs: 3000,
  certWarnDays: 14,
  certDigestDays: 30,
  domainWarnDays: 30,
  concurrency: 6,
  historyDays: 90,
};

const OPTIONS = {
  config: { type: 'string' },
  data: { type: 'string' },
  'env-file': { type: 'string' },
  'dry-run': { type: 'boolean', default: false },
  'no-ai': { type: 'boolean', default: false },
  'print-summary': { type: 'boolean', default: false },
};

/** Parse CLI flags, load .env, read and validate the site config. */
export async function loadContext(argv = process.argv.slice(2)) {
  const { values } = parseArgs({ args: argv, options: OPTIONS, strict: true });

  const envFile = values['env-file'] ?? join(ROOT, '.env');
  if (existsSync(envFile)) process.loadEnvFile(envFile);

  const configPath = resolve(values.config ?? process.env.NIGHTWATCH_CONFIG ?? join(ROOT, 'sites.json'));
  const dataDir = resolve(values.data ?? process.env.NIGHTWATCH_DATA ?? join(ROOT, 'data'));
  const raw = JSON.parse(await readFile(configPath, 'utf8'));
  const { defaults, sites } = normalizeConfig(raw);

  return {
    configPath,
    dataDir,
    statePath: join(dataDir, 'state.json'),
    defaults,
    sites,
    dryRun: values['dry-run'],
    noAi: values['no-ai'] || process.env.NIGHTWATCH_AI === 'off',
    printSummary: values['print-summary'],
  };
}

/** Flatten clients → sites, fill defaults, and fail loudly on bad config. */
export function normalizeConfig(raw) {
  const defaults = { ...DEFAULTS, ...(raw.defaults ?? {}) };
  const sites = [];
  const ids = new Set();

  for (const client of raw.clients ?? []) {
    if (!client.name) throw new Error('Every client in the config needs a "name".');
    for (const s of client.sites ?? []) {
      if (!s.id) throw new Error(`A site under client "${client.name}" has no "id".`);
      if (ids.has(s.id)) throw new Error(`Duplicate site id "${s.id}".`);
      ids.add(s.id);

      const pages = (s.pages ?? []).map((p) => (typeof p === 'string' ? { url: p } : { ...p }));
      if (!pages.length) throw new Error(`Site "${s.id}" needs at least one page.`);
      for (const p of pages) {
        const u = new URL(p.url);
        if (u.protocol !== 'https:' && u.protocol !== 'http:') {
          throw new Error(`Site "${s.id}": page URL must be http(s): ${p.url}`);
        }
      }

      let websocket = null;
      if (s.websocket) {
        websocket = typeof s.websocket === 'string' ? { url: s.websocket } : { ...s.websocket };
        const u = new URL(websocket.url);
        if (u.protocol !== 'wss:' && u.protocol !== 'ws:') {
          throw new Error(`Site "${s.id}": websocket URL must be ws(s): ${websocket.url}`);
        }
        websocket.okStatus ??= [101];
      }

      const firstHost = new URL(pages[0].url).hostname;
      sites.push({
        id: s.id,
        name: s.name ?? firstHost,
        client: client.name,
        domain: s.domain === false ? null : (s.domain ?? guessRegistrableDomain(firstHost)),
        pages,
        websocket,
        wordpress: Boolean(s.wordpress),
        paused: Boolean(s.paused || client.paused),
      });
    }
  }

  if (!sites.length) throw new Error('No sites configured.');
  return { defaults, sites };
}
