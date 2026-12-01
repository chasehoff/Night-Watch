import { fmtDuration, fmtTime, fmtDate, daysText } from './util.mjs';

const ERROR_TEXT = {
  ECONNREFUSED: 'connection refused',
  ECONNRESET: 'connection reset by the server',
  ETIMEDOUT: 'could not connect (timed out)',
  EPIPE: 'connection dropped by the server',
  ENOTFOUND: 'domain does not resolve (DNS)',
  EAI_AGAIN: 'DNS lookup failed',
  EHOSTUNREACH: 'host unreachable',
  ENETUNREACH: 'network unreachable',
  EPROTO: 'TLS handshake failed',
  CERT_HAS_EXPIRED: 'TLS certificate has expired',
  ERR_TLS_CERT_ALTNAME_INVALID: 'TLS certificate does not match the hostname',
  DEPTH_ZERO_SELF_SIGNED_CERT: 'TLS certificate is self-signed',
  SELF_SIGNED_CERT_IN_CHAIN: 'TLS chain contains a self-signed certificate',
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'TLS chain is incomplete',
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: 'TLS chain is incomplete',
  TOO_MANY_REDIRECTS: 'redirect loop (more than 5 redirects)',
};

export function describeError(code, { timeoutMs = 10_000 } = {}) {
  if (code === 'TIMEOUT') return `no response within ${Math.round(timeoutMs / 1000)} s`;
  return ERROR_TEXT[code] ?? code;
}

/** Plain-language reason one check failed. */
export function describeCheck(check, opts = {}) {
  if (check.ok) return 'ok';
  if (check.error === 'BAD_STATUS') {
    if (check.kind === 'ws') return `handshake answered HTTP ${check.status}`;
    return `HTTP ${check.status}${check.statusText ? ` ${check.statusText}` : ''}`;
  }
  if (check.error === 'EXPECT_MISSING') return `HTTP ${check.status}, but the page no longer contains "${check.expect}"`;
  return describeError(check.error, opts);
}

function checkLabel(check, site) {
  if (check.kind === 'ws') return 'WebSocket';
  if (site.pages.length < 2 && !site.websocket) return null;
  const path = new URL(check.url).pathname;
  return path === '/' ? 'home page' : path;
}

/** One line explaining why a site failed, e.g. "/contact: HTTP 500". */
export function siteErrorText({ site, checks }, opts = {}) {
  const failing = checks.filter((c) => !c.ok);
  if (!failing.length) return null;
  return failing
    .map((c) => {
      const label = checkLabel(c, site);
      const why = describeCheck(c, opts);
      return label ? `${label}: ${why}` : why;
    })
    .join('; ');
}

function singleAlert(ev, site) {
  if (ev.type === 'down') {
    return {
      kind: 'down',
      label: site.name,
      siteIds: [ev.siteId],
      title: `${site.name} is down`,
      message: `${ev.error}\nFailing since ${fmtTime(ev.openedAt)} · ${site.client}`,
      priority: 4,
      tags: ['rotating_light'],
      click: site.pages[0].url,
    };
  }
  return {
    kind: 'recovered',
    label: site.name,
    siteIds: [ev.siteId],
    title: `${site.name} is back up`,
    message: `Down for ${fmtDuration(ev.durationMs)} (since ${fmtTime(ev.openedAt)}).\nCause was: ${ev.error}`,
    priority: 3,
    tags: ['white_check_mark'],
    click: site.pages[0].url,
  };
}

function groupAlert(type, ip, evs, sitesById) {
  const names = evs.map((e) => sitesById.get(e.siteId)?.name ?? e.siteId);
  const label = `${evs.length} sites on ${ip}`;
  if (type === 'down') {
    const since = Math.min(...evs.map((e) => e.openedAt));
    return {
      kind: 'down',
      label,
      ip,
      siteIds: evs.map((e) => e.siteId),
      title: `${evs.length} sites down on the same server`,
      message:
        evs.map((e, i) => `• ${names[i]}: ${e.error}`).join('\n') +
        `\nAll of them resolve to ${ip}, so the server or its network is the likely cause. Failing since ${fmtTime(since)}.`,
      priority: 5,
      tags: ['rotating_light'],
      click: sitesById.get(evs[0].siteId)?.pages[0].url,
    };
  }
  return {
    kind: 'recovered',
    label,
    ip,
    siteIds: evs.map((e) => e.siteId),
    title: `${evs.length} sites back up on ${ip}`,
    message: evs.map((e, i) => `• ${names[i]}: down ${fmtDuration(e.durationMs)}`).join('\n'),
    priority: 3,
    tags: ['white_check_mark'],
  };
}

/**
 * Turn state-change events into push messages. Two or more sites that
 * change the same way in the same run and resolve to the same IP become
 * one grouped message.
 */
export function buildAlerts(events, sitesById) {
  const out = [];
  for (const type of ['down', 'recovered']) {
    const groups = new Map();
    for (const ev of events) {
      if (ev.type !== type) continue;
      const key = ev.ip ?? `site:${ev.siteId}`;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(ev);
    }
    for (const [key, evs] of groups) {
      if (evs.length >= 2 && !key.startsWith('site:')) out.push(groupAlert(type, key, evs, sitesById));
      else for (const ev of evs) out.push(singleAlert(ev, sitesById.get(ev.siteId)));
    }
  }
  return out;
}

export function certAlert(host, tls) {
  return {
    kind: 'cert',
    title: `TLS certificate for ${host} expires ${daysText(tls.daysLeft)}`,
    message: `Valid until ${fmtDate(tls.validTo)}${tls.issuer ? ` (issuer: ${tls.issuer})` : ''}. Auto-renewal normally replaces it well before this, so check the renewal job on the server.`,
    priority: tls.daysLeft <= 7 ? 4 : 3,
    tags: ['lock'],
    click: `https://${host}/`,
  };
}

export function domainAlert(domain, info) {
  return {
    kind: 'domain',
    title: `${domain} expires ${daysText(info.daysLeft)}`,
    message: `Registration ends ${fmtDate(info.expiresAt)}${info.registrar ? ` (registrar: ${info.registrar})` : ''}. Renew it or confirm auto-renew is on.`,
    priority: info.daysLeft <= 14 ? 4 : 3,
    tags: ['hourglass'],
  };
}
