import http from 'node:http';
import https from 'node:https';
import { randomBytes } from 'node:crypto';
import { USER_AGENT, errCode } from '../util.mjs';

/**
 * Start a WebSocket handshake and report the status the server answers
 * with. Healthy when that status is in ws.okStatus (default [101]).
 * The connection is closed right away; no frames are exchanged.
 */
export function checkWebSocket(ws, { timeoutMs = 10_000 } = {}) {
  return new Promise((resolve) => {
    const target = new URL(ws.url);
    target.protocol = target.protocol === 'wss:' ? 'https:' : 'http:';
    const mod = target.protocol === 'https:' ? https : http;
    const okStatus = ws.okStatus ?? [101];
    const started = performance.now();
    let settled = false;
    let req;
    const finish = (r) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const status = r.status ?? null;
      const ok = !r.error && okStatus.includes(status);
      resolve({
        kind: 'ws',
        url: ws.url,
        ms: Math.round(performance.now() - started),
        ip: r.ip ?? null,
        status,
        ok,
        ...(ok ? {} : { error: r.error ?? 'BAD_STATUS' }),
      });
    };
    const timer = setTimeout(() => {
      finish({ error: 'TIMEOUT' });
      req.destroy();
    }, timeoutMs);

    req = mod.request(target, {
      agent: false,
      headers: {
        'user-agent': USER_AGENT,
        connection: 'Upgrade',
        upgrade: 'websocket',
        'sec-websocket-version': '13',
        'sec-websocket-key': randomBytes(16).toString('base64'),
        origin: ws.origin ?? `https://${target.host}`,
      },
    });
    req.on('upgrade', (res, socket) => {
      const ip = socket.remoteAddress;
      socket.destroy();
      finish({ status: res.statusCode, ip });
    });
    req.on('response', (res) => {
      const ip = res.socket?.remoteAddress;
      res.on('error', () => {});
      res.destroy();
      finish({ status: res.statusCode, ip });
    });
    req.on('error', (e) => finish({ error: errCode(e) }));
    req.end();
  });
}
