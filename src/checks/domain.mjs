import net from 'node:net';
import { USER_AGENT, daysUntil, errCode } from '../util.mjs';

/** Pull expiry and registrar out of an RDAP domain response. */
export function parseRdap(data, now = Date.now()) {
  const expiry = (data.events ?? []).find((e) => e.eventAction === 'expiration');
  const registrar = (data.entities ?? []).find((e) => (e.roles ?? []).includes('registrar'));
  const registrarName = registrar?.vcardArray?.[1]?.find((v) => v[0] === 'fn')?.[3] ?? null;
  return {
    expiresAt: expiry?.eventDate ?? null,
    daysLeft: expiry ? daysUntil(expiry.eventDate, now) : null,
    registrar: registrarName,
  };
}

/** Pull expiry and registrar out of a WHOIS reply (the usual registry field names). */
export function parseWhois(text, now = Date.now()) {
  const field = (re) => re.exec(text)?.[1]?.trim() || null;
  const raw = field(
    /^\s*(?:Registry Expiry Date|Registrar Registration Expiration Date|Expiration Date|Expiry Date|paid-till):\s*(.+)$/im,
  );
  const date = raw ? new Date(raw) : null;
  const valid = date && !Number.isNaN(date.getTime());
  return {
    expiresAt: valid ? date.toISOString() : null,
    daysLeft: valid ? daysUntil(date, now) : null,
    registrar: field(/^\s*Registrar:\s*(.+)$/im),
  };
}

/** One WHOIS query over TCP port 43; resolves with the raw reply. */
export function whoisQuery(server, query, { timeoutMs = 10_000 } = {}) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(43, server);
    let out = '';
    socket.setEncoding('utf8');
    socket.setTimeout(timeoutMs, () => socket.destroy(Object.assign(new Error('WHOIS timed out'), { code: 'TIMEOUT' })));
    socket.on('connect', () => socket.write(`${query}\r\n`));
    socket.on('data', (chunk) => {
      out += chunk;
      if (out.length > 256 * 1024) socket.destroy();
    });
    socket.on('close', (hadError) => {
      if (!hadError) resolve(out);
    });
    socket.on('error', reject);
  });
}

const whoisServers = new Map();

/** Domain expiry via WHOIS, finding the registry's server through whois.iana.org. */
export async function whoisLookup(domain, { timeoutMs = 10_000, query = whoisQuery } = {}) {
  try {
    const tld = domain.split('.').pop().toLowerCase();
    if (!whoisServers.has(tld)) {
      const iana = await query('whois.iana.org', tld, { timeoutMs });
      whoisServers.set(tld, /^whois:\s*(\S+)/im.exec(iana)?.[1] ?? null);
    }
    const server = whoisServers.get(tld);
    if (!server) return { domain, ok: false, error: 'WHOIS_NO_SERVER' };
    const info = parseWhois(await query(server, domain, { timeoutMs }));
    if (!info.expiresAt) return { domain, ok: false, error: 'WHOIS_NO_EXPIRY' };
    return { domain, ok: true, source: 'whois', ...info };
  } catch (e) {
    return { domain, ok: false, error: `WHOIS_${errCode(e)}` };
  }
}

/** Domain expiry via the public RDAP bootstrap at rdap.org. Never throws. */
export async function rdapLookup(domain, { timeoutMs = 15_000, fetchImpl = fetch } = {}) {
  try {
    const res = await fetchImpl(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      headers: { accept: 'application/rdap+json, application/json', 'user-agent': USER_AGENT },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return { domain, ok: false, error: `RDAP_HTTP_${res.status}` };
    const info = parseRdap(await res.json());
    if (!info.expiresAt) return { domain, ok: false, error: 'RDAP_NO_EXPIRY' };
    return { domain, ok: true, source: 'rdap', ...info };
  } catch (e) {
    return { domain, ok: false, error: `RDAP_${errCode(e)}` };
  }
}

/**
 * Domain expiry: RDAP first, then WHOIS for registries without RDAP
 * (.co and many country domains). Never throws.
 */
export async function checkDomain(domain, { timeoutMs = 15_000, fetchImpl = fetch, whois = whoisLookup } = {}) {
  const rdap = await rdapLookup(domain, { timeoutMs, fetchImpl });
  if (rdap.ok) return rdap;
  const fallback = await whois(domain, { timeoutMs: Math.min(timeoutMs, 10_000) });
  if (fallback.ok) return fallback;
  return { domain, ok: false, error: `${rdap.error}, ${fallback.error}` };
}
