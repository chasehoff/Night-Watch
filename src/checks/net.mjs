import { promises as dns } from 'node:dns';
import net from 'node:net';
import { errCode } from '../util.mjs';

/** Resolve a hostname to all of its addresses, IPv4 first. Never throws. */
export async function resolveHost(host) {
  try {
    const addrs = await dns.lookup(host, { all: true });
    addrs.sort((a, b) => a.family - b.family);
    return { ok: true, addresses: addrs.map((a) => a.address) };
  } catch (e) {
    return { ok: false, error: errCode(e), addresses: [] };
  }
}

/** Can we open a TCP connection? Separates "server gone" from "web app broken". */
export function tcpProbe(host, port, timeoutMs = 5000) {
  return new Promise((resolve) => {
    const started = performance.now();
    const sock = net.connect({ host, port });
    let settled = false;
    const finish = (r) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      resolve({ port, ms: Math.round(performance.now() - started), ...r });
    };
    sock.setTimeout(timeoutMs, () => finish({ ok: false, error: 'TIMEOUT' }));
    sock.once('connect', () => finish({ ok: true }));
    sock.once('error', (e) => finish({ ok: false, error: errCode(e) }));
  });
}

/**
 * Whether this server itself has outbound connectivity. Used when every
 * site fails at once, to tell "all sites down" from "monitor offline".
 */
export async function internetReachable(timeoutMs = 4000) {
  const probes = await Promise.all([tcpProbe('1.1.1.1', 443, timeoutMs), tcpProbe('8.8.8.8', 443, timeoutMs)]);
  return probes.some((p) => p.ok);
}
