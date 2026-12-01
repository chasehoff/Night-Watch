// Network checks against local servers: no internet needed.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { checkPage, request } from '../src/checks/http.mjs';
import { checkWebSocket } from '../src/checks/ws.mjs';
import { tcpProbe } from '../src/checks/net.mjs';
import { checkSite } from '../src/site-check.mjs';

let server;
let base;
let wsBase;
let closedPort;

before(async () => {
  server = http.createServer((req, res) => {
    switch (req.url) {
      case '/':
        res.end('<title>Glabbio LLC</title> hello');
        break;
      case '/moved':
        res.writeHead(301, { location: '/' }).end();
        break;
      case '/loop':
        res.writeHead(302, { location: '/loop' }).end();
        break;
      case '/boom':
        res.writeHead(500, { 'content-type': 'text/plain' }).end('upstream exploded');
        break;
      case '/hang':
        break; // never answers
      default:
        res.writeHead(404).end();
    }
  });
  server.on('upgrade', (req, socket) => {
    if (req.url === '/ws-open') {
      socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n');
    } else if (req.url === '/ws-reject') {
      socket.write('HTTP/1.1 403 Rejected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
      socket.end();
    } else if (req.url === '/ws-broken') {
      socket.write('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
      socket.end();
    }
    // '/ws-hang': say nothing
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
  wsBase = `ws://127.0.0.1:${server.address().port}`;

  const tmp = net.createServer();
  await new Promise((r) => tmp.listen(0, '127.0.0.1', r));
  closedPort = tmp.address().port;
  await new Promise((r) => tmp.close(r));
});

after(() => server.closeAllConnections?.() ?? server.close());

test('a healthy page with the expected text passes', async () => {
  const r = await checkPage({ url: `${base}/`, expect: 'Glabbio LLC' });
  assert.equal(r.ok, true);
  assert.equal(r.status, 200);
  assert.equal(r.ip, '127.0.0.1');
  assert.ok(r.ms >= 0);
});

test('a 200 page missing the expected text fails', async () => {
  const r = await checkPage({ url: `${base}/`, expect: 'Helix' });
  assert.equal(r.ok, false);
  assert.equal(r.error, 'EXPECT_MISSING');
  assert.match(r.bodySnippet, /hello/);
});

test('redirects are followed', async () => {
  const r = await checkPage({ url: `${base}/moved`, expect: 'Glabbio' });
  assert.equal(r.ok, true);
  assert.equal(r.redirects, 1);
  assert.equal(r.finalUrl, `${base}/`);
});

test('a redirect loop fails', async () => {
  const r = await checkPage({ url: `${base}/loop` });
  assert.equal(r.error, 'TOO_MANY_REDIRECTS');
});

test('a 5xx fails and keeps evidence for triage', async () => {
  const r = await checkPage({ url: `${base}/boom` });
  assert.equal(r.ok, false);
  assert.equal(r.error, 'BAD_STATUS');
  assert.equal(r.status, 500);
  assert.equal(r.headers['content-type'], 'text/plain');
  assert.equal(r.bodySnippet, 'upstream exploded');
});

test('okStatus can accept a non-2xx page', async () => {
  const r = await checkPage({ url: `${base}/nope`, okStatus: [404] });
  assert.equal(r.ok, true);
});

test('a server that never answers times out on time', async () => {
  const t0 = Date.now();
  const r = await checkPage({ url: `${base}/hang` }, { timeoutMs: 300 });
  assert.equal(r.error, 'TIMEOUT');
  assert.ok(Date.now() - t0 < 2000);
});

test('a closed port is reported as connection refused', async () => {
  const r = await request(`http://127.0.0.1:${closedPort}/`, { timeoutMs: 2000 });
  assert.equal(r.error, 'ECONNREFUSED');
  const p = await tcpProbe('127.0.0.1', closedPort, 2000);
  assert.equal(p.ok, false);
});

test('WebSocket: 101 passes by default', async () => {
  const r = await checkWebSocket({ url: `${wsBase}/ws-open` });
  assert.equal(r.ok, true);
  assert.equal(r.status, 101);
});

test('WebSocket: 403 passes when listed in okStatus (Helix without a session)', async () => {
  assert.equal((await checkWebSocket({ url: `${wsBase}/ws-reject` })).ok, false);
  const r = await checkWebSocket({ url: `${wsBase}/ws-reject`, okStatus: [101, 403] });
  assert.equal(r.ok, true);
  assert.equal(r.status, 403);
});

test('WebSocket: 502 fails even with a lenient okStatus', async () => {
  const r = await checkWebSocket({ url: `${wsBase}/ws-broken`, okStatus: [101, 403] });
  assert.equal(r.ok, false);
  assert.equal(r.error, 'BAD_STATUS');
  assert.equal(r.status, 502);
});

test('WebSocket: silence times out', async () => {
  const r = await checkWebSocket({ url: `${wsBase}/ws-hang` }, { timeoutMs: 300 });
  assert.equal(r.error, 'TIMEOUT');
});

test('checkSite is down if any page or the WebSocket fails, and says which', async () => {
  const site = {
    id: 's',
    name: 'local',
    client: 'Test',
    pages: [{ url: `${base}/`, expect: 'Glabbio' }, { url: `${base}/boom` }],
    websocket: { url: `${wsBase}/ws-reject`, okStatus: [101, 403] },
  };
  const r = await checkSite(site, { timeoutMs: 2000 });
  assert.equal(r.ok, false);
  assert.equal(r.ip, '127.0.0.1');
  assert.equal(r.error, '/boom: HTTP 500 Internal Server Error');
  assert.equal(r.checks.length, 3);

  const healthy = await checkSite({ ...site, pages: [site.pages[0]] }, { timeoutMs: 2000 });
  assert.equal(healthy.ok, true);
  assert.equal(healthy.error, null);
});
