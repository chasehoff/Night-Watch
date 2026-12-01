import { fetchFollow, request } from './http.mjs';

const SIX_MONTHS = 15_552_000;

function headerValues(rawHeaders, name) {
  const out = [];
  for (let i = 0; i < rawHeaders.length; i += 2) {
    if (rawHeaders[i].toLowerCase() === name) out.push(rawHeaders[i + 1]);
  }
  return out;
}

function maxAge(value) {
  const m = /max-age\s*=\s*"?(\d+)/i.exec(value);
  return m ? Number(m[1]) : null;
}

/**
 * Security-header findings from a response's raw header list.
 * Severity "warn" becomes a digest action item; "info" is mentioned only.
 */
export function analyzeHeaders(rawHeaders) {
  const findings = [];

  const hsts = headerValues(rawHeaders, 'strict-transport-security');
  if (hsts.length === 0) {
    findings.push({ id: 'hsts-missing', severity: 'warn', message: 'No Strict-Transport-Security (HSTS) header.' });
  } else {
    const distinct = [...new Set(hsts.map((v) => v.trim()))];
    if (distinct.length > 1) {
      findings.push({
        id: 'hsts-conflict',
        severity: 'warn',
        message: `Strict-Transport-Security is sent ${hsts.length} times with different values (${distinct.join(' | ')}); browsers use only the first. Set it in one place.`,
      });
    } else if (hsts.length > 1) {
      findings.push({ id: 'hsts-duplicate', severity: 'info', message: `Strict-Transport-Security is sent ${hsts.length} times with the same value.` });
    }
    const ages = hsts.map(maxAge).filter((n) => n !== null);
    if (ages.length && ages[0] < SIX_MONTHS) {
      findings.push({ id: 'hsts-short', severity: 'info', message: `HSTS max-age is ${ages[0]} s, under six months.` });
    }
  }

  const csp = headerValues(rawHeaders, 'content-security-policy');
  if (csp.length === 0) {
    findings.push({ id: 'csp-missing', severity: 'info', message: 'No Content-Security-Policy header.' });
  } else if (csp.length > 1) {
    findings.push({ id: 'csp-multiple', severity: 'info', message: `${csp.length} Content-Security-Policy headers; browsers enforce all of them together.` });
  }

  if (headerValues(rawHeaders, 'x-content-type-options').length === 0) {
    findings.push({ id: 'nosniff-missing', severity: 'info', message: 'No X-Content-Type-Options: nosniff header.' });
  }

  return findings;
}

/** Header findings for a site's first page, plus whether http:// redirects to https://. */
export async function checkHeaders(site, { timeoutMs = 10_000 } = {}) {
  const page = site.pages[0];
  const r = await fetchFollow(page.url, { timeoutMs, readBody: false });
  if (r.error) return { site: site.id, ok: false, error: r.error, findings: [] };

  const findings = analyzeHeaders(r.rawHeaders);

  if (new URL(page.url).protocol === 'https:') {
    const plain = new URL(page.url);
    plain.protocol = 'http:';
    const h = await request(plain.toString(), { timeoutMs, readBody: false });
    if (h.error) {
      findings.push({ id: 'http-closed', severity: 'info', message: `Plain http:// does not answer (${h.error}).` });
    } else if (!(h.status >= 300 && h.status < 400 && String(h.headers.location ?? '').startsWith('https:'))) {
      findings.push({ id: 'no-https-redirect', severity: 'warn', message: `http:// answers ${h.status} instead of redirecting to https://.` });
    }
  }

  return { site: site.id, ok: true, findings };
}
