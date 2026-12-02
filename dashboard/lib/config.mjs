// Paths and settings shared by the collector and the web server. Everything comes from the environment.
import { join, resolve } from 'node:path';
import { readFileSync } from 'node:fs';

/** Load KEY=value lines from a .env file into process.env (only keys not already set). */
export function loadDotEnv(path) {
  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch {
    return false;
  }
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^(['"])(.*)\1$/, '$2');
  }
  return true;
}

export function dashPaths(env = process.env) {
  const data = resolve(env.DASH_DATA || '/var/lib/nightwatch-dash');
  const web = resolve(env.DASH_WEB_DATA || join(data, 'web'));
  const sitesData = resolve(env.NIGHTWATCH_DATA || env.SITEWATCH_DATA || '/var/lib/sitewatch');
  return {
    data,
    web,
    snapshot: join(data, 'snapshot.json'),
    series: join(data, 'series.json'),
    collectorState: join(data, 'collector-state.json'),
    activity: join(data, 'activity.jsonl'),
    alertState: join(data, 'alerts.json'),
    alertLog: join(data, 'alert-log.jsonl'),
    // written by the web server
    probe: join(web, 'probe.json'),
    probeSeries: join(web, 'probe-series.json'),
    devices: join(web, 'devices.json'),
    decisions: join(web, 'decisions.json'),
    settings: join(web, 'settings.json'),
    requests: join(web, 'requests.json'),
    auth: join(web, 'auth.json'),
    sessions: join(web, 'sessions.json'),
    webActivity: join(web, 'activity.jsonl'),
    // the Live page: the collector and the watcher (both root) write here, the web server reads
    live: join(data, 'live'),
    liveCollector: join(data, 'live', 'collector.jsonl'),
    liveWatch: join(data, 'live', 'watch.jsonl'),
    liveWatchState: join(data, 'live', 'watch-state.json'),
    proc: resolve(env.DASH_PROC || '/proc'),
    // the site monitor
    sitesConfig: resolve(env.NIGHTWATCH_CONFIG || env.SITEWATCH_CONFIG || '/opt/sitewatch/sites.json'),
    sitesData,
    sitesLive: join(sitesData, 'live.jsonl'),
    sitesEvents: join(sitesData, 'events.jsonl'),
  };
}
