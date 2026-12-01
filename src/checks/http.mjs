import http from 'node:http';
import https from 'node:https';
import { certInfo } from './tls.mjs';
import { USER_AGENT, errCode } from '../util.mjs';

const MAX_BODY = 512 * 1024;
const MAX_REDIRECTS = 5;
const KEEP_HEADERS = ['server', 'content-type', 'location', 'cache-control', 'retry-after', 'via', 'x-served-by', 'cf-ray', 'x-cache'];

/** One HTTP(S) request, no redirect following. Never throws. */
export function request(url, { timeoutMs = 10_000, method = 'GET', headers = {}, readBody = true } = {}) {
  return new Promise((resolve) => {
    const u = new URL(url);
    const mod = u.protocol === 'https:' ? https : http;
    const started = performance.now();
    let settled = false;
    let req;
    const done = (r) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ ms: Math.round(performance.now() - started), ...r });
    };
    const timer = setTimeout(() => {
      done({ error: 'TIMEOUT' });
      req.destroy();
    }, timeoutMs);

    req = mod.request(
      u,
      { method, agent: false, headers: { 'user-agent': USER_AGENT, accept: 'text/html,*/*;q=0.8', ...headers } },
      (res) => {
        const meta = {
          status: res.statusCode,
          statusText: res.statusMessage,
          headers: res.headers,
          rawHeaders: res.rawHeaders,
          ip: res.socket?.remoteAddress ?? null,
          tls: u.protocol === 'https:' ? certInfo(res.socket) : null,
        };
        res.on('error', (e) => done({ ...meta, error: errCode(e) }));
        if (!readBody) {
          done({ ...meta, body: '' });
          res.destroy();
          return;
        }
        const chunks = [];
        let size = 0;
        res.on('data', (c) => {
          chunks.push(c);
          size += c.length;
          if (size >= MAX_BODY) {
            done({ ...meta, body: Buffer.concat(chunks).toString('utf8') });
            res.destroy();
          }
        });
        res.on('end', () => done({ ...meta, body: Buffer.concat(chunks).toString('utf8') }));
      },
    );
    req.on('error', (e) => done({ error: errCode(e) }));
    req.end();
  });
}

/** Follow redirects; returns the final response plus the redirect chain. */
export async function fetchFollow(url, opts = {}) {
  const chain = [];
  let current = url;
  let totalMs = 0;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const r = await request(current, opts);
    totalMs += r.ms;
    if (r.error) return { ...r, ms: totalMs, url: current, chain };
    const loc = r.headers?.location;
    if (r.status >= 300 && r.status < 400 && loc) {
      chain.push({ url: current, status: r.status });
      current = new URL(loc, current).toString();
      continue;
    }
    return { ...r, ms: totalMs, url: current, chain };
  }
  return { error: 'TOO_MANY_REDIRECTS', ms: totalMs, url: current, chain };
}

export function pickHeaders(headers = {}) {
  const out = {};
  for (const k of KEEP_HEADERS) if (headers[k] !== undefined) out[k] = headers[k];
  return out;
}

/**
 * Check one page. A page is healthy when the final status is 2xx (or in
 * page.okStatus) and, if page.expect is set, the body contains that text.
 */
export async function checkPage(page, { timeoutMs = 10_000 } = {}) {
  const r = await fetchFollow(page.url, { timeoutMs });
  const base = {
    kind: 'http',
    url: page.url,
    finalUrl: r.url,
    ms: r.ms ?? null,
    ip: r.ip ?? null,
    status: r.status ?? null,
    statusText: r.statusText ?? null,
    tls: r.tls ?? null,
    redirects: r.chain.length,
  };
  if (r.error) return { ...base, ok: false, error: r.error };

  const statusOk = page.okStatus ? page.okStatus.includes(r.status) : r.status >= 200 && r.status < 300;
  const evidence = { headers: pickHeaders(r.headers), bodySnippet: (r.body ?? '').slice(0, 2048) };
  if (!statusOk) return { ...base, ok: false, error: 'BAD_STATUS', ...evidence };
  if (page.expect && !(r.body ?? '').includes(page.expect)) {
    return { ...base, ok: false, error: 'EXPECT_MISSING', expect: page.expect, ...evidence };
  }
  return { ...base, ok: true };
}
