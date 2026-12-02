#!/usr/bin/env node
// Local preview of the dashboard: node dashboard/tools/dev.mjs [path/to/dev.env]
// Binds to 127.0.0.1 and re-reads web/ on every request, so page edits show up on reload.
// The env file sets DASH_DATA (a folder with snapshot.json, series.json, web/) and anything else you need.
import { createServer } from 'node:http';
import { loadDotEnv } from '../lib/config.mjs';

const file = process.argv[2] ?? process.env.DASH_DOTENV;
if (file) loadDotEnv(file);
process.env.DASH_DEV ??= '1';
process.env.DASH_BIND ??= '127.0.0.1';
if (!process.env.DASH_DATA) {
  console.error('Set DASH_DATA (in the env file or the environment) to a data folder.');
  process.exit(2);
}
// The Live page needs /proc and the collector's live files; on a laptop, fake both (DASH_DEV_LIVE=0 turns it off).
const fakeLive = process.env.DASH_DEV_LIVE !== '0';
if (fakeLive) process.env.DASH_PROC ??= `${process.env.DASH_DATA}/fakeproc`;
const { createApp } = await import('../server/server.mjs');
const app = await createApp();
if (fakeLive) (await import('./dev-live.mjs')).startDevLive(app, { data: process.env.DASH_DATA, proc: process.env.DASH_PROC });
const port = Number(process.env.DASH_PORT || 8787);
const server = createServer((req, res) => app.handle(req, res));
server.listen(port, process.env.DASH_BIND, () => console.log(`[dev] Night Watch dashboard on http://${process.env.DASH_BIND}:${port} for ${app.origin}`));
const stop = async () => {
  server.close();
  await app.close();
  process.exit(0);
};
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
