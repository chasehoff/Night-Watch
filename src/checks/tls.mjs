import tls from 'node:tls';
import { daysUntil, errCode } from '../util.mjs';

/** Certificate facts from a connected TLS socket, or null if there is none. */
export function certInfo(socket, now = Date.now()) {
  if (!socket || typeof socket.getPeerCertificate !== 'function') return null;
  const c = socket.getPeerCertificate();
  if (!c || !c.valid_to) return null;
  return {
    validTo: new Date(c.valid_to).toISOString(),
    daysLeft: daysUntil(c.valid_to, now),
    issuer: c.issuer?.O ?? c.issuer?.CN ?? null,
    subject: c.subject?.CN ?? null,
    authorized: socket.authorized === true,
    authError: socket.authorizationError ? String(socket.authorizationError) : null,
  };
}

/**
 * Connect without enforcing validity so an expired or mismatched
 * certificate can still be read and reported.
 */
export function checkTls(host, { port = 443, timeoutMs = 10_000 } = {}) {
  return new Promise((resolve) => {
    const sock = tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout: timeoutMs }, () => {
      const info = certInfo(sock);
      sock.end();
      resolve(info ? { host, ok: info.authorized, ...info } : { host, ok: false, error: 'NO_CERTIFICATE' });
    });
    sock.on('timeout', () => {
      sock.destroy();
      resolve({ host, ok: false, error: 'TIMEOUT' });
    });
    sock.on('error', (e) => resolve({ host, ok: false, error: errCode(e) }));
  });
}
