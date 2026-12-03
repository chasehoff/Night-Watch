// Clients page: everything on the dedi grouped by who it is for. The data comes ready-made from the server
// (lib/clients.mjs); this file only lays it out. #clients/<slug> picks a client.
import { $, h, ic, raw, esc, setHtml, plural, fmtNum, fmtMs, fmtDate, fmtWhen, fmtSpan } from './util.js';
import { feed, actionButton, CTR_STATE } from './pages.js';

const TONE_DOT = { crit: 'crit', serious: 'serious', warn: 'warn', good: '' };
const TONE_BADGE = { crit: 'b-crit', serious: 'b-serious', warn: 'b-warn' };
const TONE_WORD = { crit: 'problem', serious: 'problem', warn: 'warning' };
const RUN = { h: ['Healthy', ''], r: ['Running', ''], s: ['Starting', 'warn'], u: ['Unhealthy', 'warn'], x: ['Restarting', 'crit'], e: ['Stopped', 'idle'] };
const STATE_BADGE = { h: 'b-good', r: 'b-good', s: 'b-warn', u: 'b-warn', x: 'b-crit', e: 'b-mute' };
const AXIS = { '1h': ['1 h ago', '30 min', 'now'], '24h': ['24 h ago', '12 h', 'now'], '7d': ['7 days ago', '3½ days', 'now'], '30d': ['30 days ago', '15 days', 'now'] };
const GROUPS = [
  ['look', 'Needs a look', (c) => c.kind === 'client' && c.tone !== 'good'],
  ['good', 'All good', (c) => c.kind === 'client' && c.tone === 'good'],
  ['game', 'Game servers', (c) => c.kind === 'game'],
  ['infra', 'Infrastructure', (c) => c.kind === 'infra'],
];

const pct = (p) => (p == null ? '—' : p >= 99.995 ? '100' : p.toFixed(2));
const first = (name) => String(name).split(/\s+/)[0];
const avStyle = (c) => `background:linear-gradient(140deg,hsla(${c.hue},62%,58%,.62),hsla(${c.hue + 34},58%,44%,.38))`;
const avatar = (c, cls = '') => h`<div class="av${cls ? ` ${cls}` : ''}" style="${avStyle(c)}" aria-hidden="true">${c.icon ? ic(c.icon) : c.initials}</div>`;
const upFor = (t, now) => (t ? fmtSpan(now - t) : '—');

/** The client the page shows: the one in the URL, else the first that needs a look, else the first. */
export function pickClient(v, slug) {
  const list = v.clients?.list ?? [];
  return list.find((c) => c.slug === slug) ?? list.find((c) => c.kind === 'client' && c.tone !== 'good') ?? list[0] ?? null;
}

function matches(c, S) {
  if (S.cfilter === 'look' && c.tone === 'good') return false;
  if (S.cfilter === 'unwatched' && !(c.domains.length > c.watched)) return false;
  const q = (S.cq ?? '').trim().toLowerCase();
  if (!q) return true;
  const hay = [c.name, ...c.domains.map((d) => d.name), ...c.projects.map((p) => p.name), ...c.services.map((s) => s.svc)].join(' ').toLowerCase();
  return q.split(/\s+/).every((t) => hay.includes(t));
}

function metaLine(c) {
  const svc = plural(c.services.length, 'service');
  if (c.kind === 'infra') {
    if (c.routesN != null) return `${c.ports.length ? `Ports ${c.ports.join(', ')} · ` : ''}${plural(c.routesN, 'route')}`;
    if (!c.services.length) return `${c.domains[0]?.name ?? 'On the host'} · runs on the host`;
    return `${c.domains[0] ? `${c.domains[0].name} · ` : ''}${svc}`;
  }
  if (c.kind === 'game') return `${c.ports.length ? `Port${c.ports.length === 1 ? '' : 's'} ${c.ports.slice(0, 3).join(', ')} · ` : c.domains[0] ? `${c.domains[0].name} · ` : ''}${svc}`;
  const doms = c.domains.length;
  const where = c.sites.length && doms > c.watched ? `${plural(doms, 'domain')}, ${c.watched} watched` : c.sites.length ? plural(c.sites.length, 'site') : doms ? plural(doms, 'domain') : '';
  return [where, svc].filter(Boolean).join(' · ');
}

function miniBars(bars) {
  return h`<div class="mb" title="Last 24 hours">${bars.map((b) => h`<i class="${b === 'ok' ? '' : b}"></i>`)}</div>`;
}

function listItem(c, on) {
  const why = c.reasons[0];
  const right = c.up30 != null ? h`<span class="mono">${pct(c.up30)}%</span>${c.bars24 ? miniBars(c.bars24) : ''}` : c.domains.length > c.watched && c.kind !== 'infra' ? h`<span class="nw">${ic('eye-off')}Not watched</span>` : '';
  return h`<a class="ci${on ? ' on' : ''}" href="#clients/${c.slug}"${on ? h` aria-current="page"` : ''}>${avatar(c)}<div style="min-width:0"><b>${c.name}</b>${why ? h`<div class="why ${why.tone}"><span class="dot ${TONE_DOT[why.tone]}"></span><span class="t">${why.text}</span></div>` : ''}<div class="m">${metaLine(c)}</div></div><div class="r">${right}</div></a>`;
}

export function clientList(v, S, cur) {
  const list = v.clients.list.filter((c) => matches(c, S));
  const groups = GROUPS.map(([k, label, test]) => [k, label, list.filter(test)]).filter((g) => g[2].length);
  const ua = v.clients.unassigned;
  const body = groups.length
    ? groups.map(([k, label, cs]) => h`<div class="cg">${label}<span>${cs.length}</span></div>${cs.map((c) => listItem(c, c === cur))}`)
    : h`<div class="empty">${ic('search')}<b>No client matches</b><span>Try another name or domain.</span></div>`;
  const unassigned = ua.length
    ? h`<div class="unassigned"><div class="t">${ic('tag')}${ua.length === 1 ? '1 Coolify project has' : `${ua.length} Coolify projects have`} no client yet</div>${ua.map(
        (u) => h`<div class="ua"><div style="min-width:0"><span class="mono">${u.domains[0] ?? u.label}</span><span class="s">${u.guess ? h`Looks like <b>${u.guess}</b>` : plural(u.services, 'service')}</span></div><button type="button" class="btn sm" data-act="modal" data-modal="assign:${u.project}">Assign</button></div>`,
      )}</div>`
    : '';
  return h`${body}${unassigned}`;
}

// ---------- detail ----------
function stat(icon, label, value, unit, detail, warn = false) {
  return h`<div class="st"><div class="l">${ic(icon)}${label}</div><div class="v">${value}${unit ? h`<small>${unit}</small>` : ''}</div><div class="d${warn ? ' w' : ''}">${detail}</div></div>`;
}
function stats(c, v) {
  const cw = v.clients.certWarnDays;
  const dw = v.clients.domainWarnDays;
  if (c.sites.length) {
    const issuer = c.cert?.issuer ?? '';
    return h`<div class="stats4">
      ${stat('heart-pulse', 'Uptime · 30 days', pct(c.up30), c.up30 == null ? '' : '%', c.up24 == null ? 'No checks yet' : `${pct(c.up24)}% in the last 24 h`)}
      ${stat('activity', 'Response · median', c.p50 ?? '—', c.p50 == null ? '' : 'ms', c.lastMs == null ? 'No checks yet' : `Last check ${fmtMs(c.lastMs)}`)}
      ${stat('lock-keyhole', 'Certificate', c.cert ? c.cert.days : '—', c.cert ? 'days' : '', c.cert ? (/let's encrypt/i.test(issuer) ? "Let's Encrypt, renews itself" : issuer || c.cert.host) : 'Not checked yet', c.cert != null && c.cert.days <= cw)}
      ${stat('globe', 'Domain', c.reg ? c.reg.days : '—', c.reg ? 'days' : '', c.reg ? `${c.reg.registrar ? `${c.reg.registrar.replace(/,? (LLC|Inc\.?|Ltd\.?)$/i, '')} · ` : ''}paid to ${new Date(c.reg.expiresAt).toLocaleDateString('en-US', { month: 'short', year: 'numeric' })}` : 'Not checked', c.reg != null && c.reg.days <= dw)}
    </div>`;
  }
  const running = c.services.filter((s) => s.state !== 'e');
  const oldest = running.filter((s) => s.startedAt).sort((a, b) => b.startedAt - a.startedAt)[0];
  const restarts = c.services.reduce((a, s) => a + (s.restartCount ?? 0), 0);
  return h`<div class="stats4">
    ${stat('boxes', 'Services', running.length, `/ ${c.services.length} running`, c.services.every((s) => s.state === 'h' || s.state === 'r') ? 'All up' : `${plural(c.services.length - c.services.filter((s) => s.state === 'h' || s.state === 'r').length, 'needs', 'need')} a look`, running.length < c.services.length)}
    ${stat('history', 'Up for', oldest ? fmtSpan(v.now - oldest.startedAt) : '—', '', oldest ? `Newest start ${fmtWhen(oldest.startedAt, v.now)}` : 'Not running')}
    ${stat('refresh-ccw', 'Restarts', fmtNum(restarts), '', restarts ? 'Since each container was made' : 'None', restarts > 0)}
    ${c.domains.length ? stat('globe', 'Domains', c.domains.length, '', c.watched ? `${c.watched} watched` : 'No uptime check', !c.watched && c.kind === 'client') : stat('ethernet-port', 'Public ports', c.ports.length, '', c.ports.length ? c.ports.slice(0, 4).join(', ') : 'Only through the proxy')}
  </div>`;
}

function lookRows(c, v) {
  const rows = [];
  for (const key of c.findings) {
    const f = v.findings.find((x) => x.key === key);
    if (!f) continue;
    rows.push(h`<div class="look ${f.sev}"><div class="stripe st-${f.sev}"></div><div class="sev ${f.sev}">${ic(f.icon)}</div><div style="min-width:0"><div class="t">${f.title}</div><div class="mm">${f.meta ?? f.detail}</div></div><div class="acts">${(f.actions ?? []).map((a, i) => actionButton(f, a, i))}</div></div>`);
  }
  for (const r of c.reasons.filter((x) => !x.key))
    rows.push(h`<div class="look ${r.tone}"><div class="stripe st-${r.tone}"></div><div class="sev ${r.tone}">${ic(/Certificate/.test(r.text) ? 'lock-keyhole' : /Domain/.test(r.text) ? 'hourglass' : 'snail')}</div><div style="min-width:0"><div class="t">${r.text}</div><div class="mm">${/Domain/.test(r.text) ? `Renew ${c.reg?.domain ?? 'it'}${c.reg?.registrar ? ` at ${c.reg.registrar}` : ''} before it lapses.` : /Certificate/.test(r.text) ? "Let's Encrypt renews at 30 days left; if it hasn't, check the proxy host in NPM." : 'The newest check took longer than the slow limit.'}</div></div><div class="acts"></div></div>`);
  return rows.slice(0, 4);
}

function header(c, v) {
  const projects = c.projects;
  const coolify = v.clients.coolifyUrl && projects.some((p) => p.coolify);
  const nProblems = c.reasons.length;
  const word = TONE_WORD[c.tone];
  const projLinks = projects.length
    ? h`${projects.length === 1 ? 'Coolify project ' : 'Projects '}${projects.slice(0, 3).map((p, i) => h`${i ? ', ' : ''}<button type="button" class="plink mono" data-act="modal" data-modal="assign:${p.name}" title="Move to another client">${p.name}</button>`)}${projects.length > 3 ? ` +${projects.length - 3}` : ''}`
    : 'No containers on the dedi';
  const bits = [c.sites.length ? plural(c.sites.length, 'site') : c.domains.length ? plural(c.domains.length, 'domain') : '', plural(c.services.length, 'service')].filter(Boolean).join(' · ');
  return h`<div class="card">
    <div class="dh">
      ${avatar(c, 'lg')}
      <div style="min-width:0">
        <h2>${c.name}${word ? h` <span class="badge ${TONE_BADGE[c.tone]}">${ic('triangle-alert')}${plural(nProblems, word)}</span>` : ''}</h2>
        <div class="m">${projLinks} · ${bits}</div>
      </div>
      <div class="acts">
        ${coolify ? h`<a class="btn ghost" href="${v.clients.coolifyUrl}" target="_blank" rel="noopener noreferrer">${ic('arrow-up-right')}Coolify</a>` : ''}
        ${c.kind === 'client' ? h`<button type="button" class="btn" data-act="scroll" data-target="csummary">${ic('scroll')}30-day summary</button>` : ''}
      </div>
    </div>
    ${stats(c, v)}
    ${lookRows(c, v)}
  </div>`;
}

// Long domains wrap after a dot, not in the middle of a word
const breakDots = (name) => raw(esc(name).replace(/\./g, '.<wbr>'));

function node(n, now) {
  if (n.kind === 'domain') {
    const s = !n.watched ? h`<div class="s">${ic('eye-off')}Not watched</div>` : n.status === 'down' ? h`<div class="s"><span class="dot crit"></span>Down</div>` : h`<div class="s"><span class="dot"></span>Up${n.lastMs != null ? ` · ${fmtMs(n.lastMs)}` : ''}</div>`;
    return h`<div class="pn edge"><div class="ic">${ic('globe')}</div><b>${breakDots(n.name)}</b>${s}</div>`;
  }
  if (n.kind === 'host') return h`<div class="pn"><div class="ic">${ic('server')}</div><b>${n.svc}</b><div class="s"><span class="dot"></span>Port ${n.port ?? '?'}</div></div>`;
  if (n.kind === 'missing') return h`<div class="pn"><div class="ic">${ic('box')}</div><b>${n.svc}</b><div class="s"><span class="dot idle"></span>Not found</div></div>`;
  const [label, dot] = RUN[n.state] ?? [n.state, 'idle'];
  return h`<div class="pn">${n.net ? h`<span class="net p">${n.net}</span>` : ''}<div class="ic">${ic(n.icon)}</div><b>${n.svc}</b><div class="s"><span class="dot ${dot}"></span>${label}${n.state !== 'e' && n.startedAt ? ` · ${upFor(n.startedAt, now)}` : ''}</div></div>`;
}

function link(l) {
  const ghosts = l.ghosts.length
    ? h`<div class="fork"></div><div class="ghosts"><small>also answer to ${l.label}</small>${l.ghosts.map((g) => h`<${g.slug ? 'a' : 'div'} class="ghost"${g.slug ? h` href="#clients/${g.slug}"` : ''}><span class="av" style="${avStyle(g)}">${g.initials}</span><span><b>${g.client}</b> · ${g.svc}</span></${g.slug ? 'a' : 'div'}>`)}</div>`
    : '';
  return h`<div class="pl${l.warn ? ' w' : ''}"><span title="${l.label}">${l.label}</span>${ghosts}</div>`;
}

function pathCard(c, v) {
  if (!c.paths.length) return '';
  const paths = c.paths.map((p) => {
    const parts = [];
    p.cols.forEach((col, i) => {
      if (i) parts.push(link(p.links[i - 1]));
      parts.push(h`<div class="pcol">${col.map((n) => node(n, v.now))}</div>`);
    });
    return h`<div class="path${p.links.some((l) => l.ghosts.length) ? ' ghosted' : ''}">${parts}</div>`;
  });
  const callouts = c.clashes.map((x) => {
    const who = x.holders.length > 1 ? `${x.holders.slice(0, -1).join(', ')} and ${x.holders.at(-1)}` : x.holders[0] ?? 'another client';
    const mine = first(c.name);
    return h`<div class="callout">${ic('triangle-alert')}<div><b>${mine}'s ${x.front} finds its ${x.name} by the name "${x.name}", which ${who} ${x.holders.length > 1 ? 'also answer' : 'also answers'} to on the shared ${x.net} network.</b> ${x.down ? h`Right now ${mine}'s own "${x.name}" can't be reached, so lookups land on ${who}. ` : h`If ${mine}'s own ${x.name} is down when the ${x.front} starts or looks it up, it can get ${who}'s instead and keep using it. `}The lasting fix is a unique name such as <span class="mono">${c.slug.split('-')[0]}-${x.name}</span> in the app.</div></div>`;
  });
  return h`<div class="card">
    <div class="ch"><div class="ct">${ic('map')}How a visit reaches ${first(c.name)}</div><span class="link">From NPM routes and Docker networks</span></div>
    ${paths}
    ${callouts}
  </div>`;
}

function sitesCard(c, v, S) {
  const unwatched = c.domains.filter((d) => !d.watched);
  if (!c.sites.length && !c.domains.length) return '';
  const rows = c.sites.map((s) => {
    const r = v.sites.rows.find((x) => x.id === s.id);
    const tone = s.down ? 'crit' : s.slow ? 'warn' : '';
    return h`<div class="siteline">
      <div class="n"><b><span class="dot ${tone}"></span>${s.name}</b><small>${plural(s.pages, 'page')} checked every 5 min</small></div>
      <div class="bars">${(r?.bars ?? []).map((b) => h`<i class="${b === 'ok' ? '' : b}"></i>`)}</div>
      <div class="ms">${r?.down ? 'down' : fmtMs(r?.lastMs ?? s.lastMs)}<small>median ${fmtMs(r?.p50Ms ?? s.p50)}</small></div>
      <div class="up">${r?.uptimePct == null ? '—' : `${pct(r.uptimePct)}%`}<small>30 d ${pct(s.up30)}%</small></div>
    </div>`;
  });
  const ax = AXIS[S.range] ?? AXIS['24h'];
  return h`<div class="card">
    <div class="ch"><div class="ct">${ic('globe')}${c.sites.length ? 'Sites' : 'Domains'}</div>${c.sites.length ? h`<div class="seg" role="group" aria-label="Time range">${['1h', '24h', '7d', '30d'].map((r) => h`<button type="button" data-range="${r}" class="${r === S.range ? 'on' : ''}" aria-pressed="${r === S.range}">${r}</button>`)}</div>` : ''}</div>
    ${rows}
    ${c.sites.length ? h`<div class="axis" aria-hidden="true"><i></i><div><span>${ax[0]}</span><span>${ax[1]}</span><span>${ax[2]}</span></div></div>` : ''}
    ${unwatched.length
      ? h`<div class="unw">${c.sites.length ? h`<div class="unwh">${ic('eye-off')}Not watched</div>` : ''}${unwatched.map((d) => h`<div class="dline"><span class="mono">${d.name}</span><span class="muted">${d.to.length ? `→ ${d.to.join(', ')}` : ''}</span>${d.cert?.days != null ? h`<span class="muted">certificate ${d.cert.days} days</span>` : h`<span></span>`}<span class="nw">${ic('eye-off')}No uptime check</span></div>`)}<div class="note">${ic('info')}<span>Add a site for ${unwatched.length === 1 ? 'it' : 'them'} in sites.json to get uptime, certificate and domain checks.</span></div></div>`
      : ''}
  </div>`;
}

function servicesCard(c, v) {
  if (!c.services.length) return '';
  const check = (s) => (s.health === 'healthy' ? h`<span>Passing</span>` : s.health === 'unhealthy' ? h`<span style="color:var(--warn-ink)" title="${s.check ?? ''}">Failing</span>` : s.health === 'starting' ? h`<span class="muted">Starting</span>` : h`<span class="muted">None set</span>`);
  const many = c.projects.length > 1;
  const sub = (s) =>
    [many ? s.project : '', s.routes.length ? `serves ${s.routes[0]}${s.routes.length > 1 ? ` +${s.routes.length - 1}` : ''}` : s.role, s.onProxy ? 'on proxy' : '', s.restartCount ? `${fmtNum(s.restartCount)} restart${s.restartCount === 1 ? '' : 's'}` : '', s.ports.length ? `port ${s.ports.join(', ')}` : '']
      .filter(Boolean)
      .join(' · ') || s.image;
  return h`<div class="card s7">
    <div class="ch"><div class="ct">${ic('boxes')}Services</div><span class="link">${plural(c.services.length, 'container')}</span></div>
    <table class="svc">
      <thead><tr><th>Service</th><th>State</th><th>Up for</th><th>Check</th></tr></thead>
      <tbody>${c.services.map(
        (s) => h`<tr class="click" role="button" tabindex="0" data-act="modal" data-modal="logs:${s.id}" title="${s.name}"><td><div class="nm"><div class="ic">${ic(s.icon)}</div><div style="min-width:0"><b>${s.svc}</b><small>${sub(s)}</small></div></div></td><td><span class="badge ${STATE_BADGE[s.state] ?? 'b-mute'}">${(RUN[s.state] ?? [CTR_STATE[s.state]?.label ?? s.state])[0]}</span></td><td class="num">${s.state === 'e' ? '—' : upFor(s.startedAt, v.now)}</td><td>${check(s)}</td></tr>`,
      )}</tbody>
    </table>
  </div>`;
}

function activityCard(c, v) {
  const items = c.activity.map((a) => ({ t: a.t, kind: a.kind, title: a.n > 1 ? `${a.title} (${a.n}×)` : a.title, detail: a.n > 1 ? `${a.detail ? `${a.detail} · ` : ''}since ${fmtWhen(a.from, v.now)}` : a.detail }));
  return h`<div class="card ${c.services.length ? 's5' : 's12'}">
    <div class="ch"><div class="ct">${ic('history')}Activity</div><span class="link">30 days</span></div>
    ${feed(items, v.now)}
  </div>`;
}

/** The 30-day summary as plain lines, for the card and for Copy. */
export function summaryLines(c, now) {
  const from = new Date(now - 30 * 86400000);
  const day = (d) => d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
  const lines = [`${c.name} · ${day(from)} to ${day(new Date(now))}, ${new Date(now).getFullYear()}`];
  for (const s of c.sites) lines.push(s.up30 == null ? `${s.name} has no uptime checks in this period yet.` : `${s.name} passed ${pct(s.up30)}% of uptime checks${s.p50_30 != null ? `, with a median response of ${s.p50_30} ms` : ''}.`);
  if (c.cert) lines.push(`The security certificate is valid for ${c.cert.days} more days${/let's encrypt/i.test(c.cert.issuer ?? '') ? ' and renews automatically' : ''}.`);
  if (c.reg) lines.push(`The domain is registered through ${new Date(c.reg.expiresAt).toLocaleDateString('en-US', { month: 'long', year: 'numeric' })}.`);
  const up = c.services.filter((s) => s.state === 'h' || s.state === 'r').length;
  const n = c.services.length;
  if (n === 1) lines.push(up ? 'The service is running on the server.' : "The service isn't running normally.");
  else if (n) lines.push(up === n ? `All ${n} services are running on the server.` : `${up} of ${n} services ${up === 1 ? 'is' : 'are'} running normally.`);
  const unwatched = c.domains.filter((d) => !d.watched).map((d) => d.name);
  if (unwatched.length && !c.sites.length) lines.push(`${unwatched.join(', ')} ${unwatched.length === 1 ? 'is' : 'are'} not monitored for uptime yet.`);
  return lines;
}
function summaryCard(c, v) {
  if (c.kind !== 'client') return '';
  const lines = summaryLines(c, v.now);
  const text = [lines[0], '', ...lines.slice(1).map((l) => `- ${l}`)].join('\n');
  return h`<div class="card" id="csummary">
    <div class="ch"><div class="ct">${ic('scroll')}30-day summary</div><button type="button" class="btn sm" data-act="copy" data-copy="${text}">${ic('copy')}Copy</button></div>
    <div class="report"><b>${lines[0]}</b><ul>${lines.slice(1).map((l) => h`<li>${l}</li>`)}</ul></div>
  </div>`;
}

function detail(c, v, S) {
  if (!c) return h`<div class="card">${h`<div class="empty">${ic('users')}<b>No clients yet</b><span>Clients show up once the collector has reported containers and routes.</span></div>`}</div>`;
  return h`${header(c, v)}${pathCard(c, v)}${sitesCard(c, v, S)}<div class="grid dgrid">${servicesCard(c, v)}${activityCard(c, v)}</div>${summaryCard(c, v)}`;
}

function kpis(v) {
  const k = v.clients.kpis;
  const card = (icon, label, value, unit, d, warn) => h`<div class="card s3"><div class="l">${ic(icon)}${label}</div><div class="v">${value}${unit ? h`<small>${unit}</small>` : ''}</div><div class="d${warn ? ' w' : ''}">${d}</div></div>`;
  const extra = [k.games ? plural(k.games, 'game') : '', k.infra ? `${k.infra} infra` : ''].filter(Boolean).join(', ');
  const r = k.renewal;
  return h`<div class="grid kpis4">
    ${card('users', 'Clients', k.clients, extra ? `+ ${extra}` : '', k.needLook ? `${k.needLook} need${k.needLook === 1 ? 's' : ''} a look` : 'All good', k.needLook > 0)}
    ${card('globe', 'Domains watched', k.watched, `of ${k.domains}`, k.domains - k.watched ? `${plural(k.domains - k.watched, 'public domain')} ${k.domains - k.watched === 1 ? 'has' : 'have'} no uptime check` : 'Every public domain is checked', k.domains - k.watched > 0)}
    ${card('heart-pulse', 'Uptime · 30 days', pct(k.uptime30), k.uptime30 == null ? '' : '%', k.lowest ? `Lowest: ${k.lowest.name}, ${pct(k.lowest.pct)}%` : 'Across every watched site', false)}
    ${card('hourglass', 'Next renewal', r ? r.days : '—', r ? 'days' : '', r ? `${r.domain} domain${r.registrar ? ` · ${r.registrar.replace(/,? (LLC|Inc\.?|Ltd\.?)$/i, '')}` : ''}` : 'No domain dates yet', r != null && r.days <= v.clients.domainWarnDays)}
  </div>`;
}

function html(v, S) {
  if (!v.clients) return h`<div class="top"><div><h1>Clients</h1></div></div><div class="card"><div class="empty">${ic('users')}<b>Not available</b><span>The server is older than this page. Deploy again.</span></div></div>`;
  const cur = pickClient(v, S.jump);
  const seg = [['all', 'All'], ['look', 'Needs a look'], ['unwatched', 'Not watched']];
  return h`
    <div class="top">
      <div>
        <h1>Clients</h1>
        <div class="sub">Everything on the dedi, grouped by who it's for · from Coolify, Nginx Proxy Manager and the site monitor${v.clients.checkedDay ? ` · expiry checked ${fmtDate(Date.parse(`${v.clients.checkedDay}T12:00:00`))}` : ''}</div>
      </div>
      <div class="tools">
        <label class="kbd search">${ic('search')}<input id="cq" type="search" placeholder="Find a client or domain" value="${S.cq ?? ''}" autocomplete="off" spellcheck="false" aria-label="Find a client or domain"></label>
        <div class="seg" role="group" aria-label="Show">${seg.map(([k, label]) => h`<button type="button" data-act="cfilter" data-f="${k}" class="${(S.cfilter ?? 'all') === k ? 'on' : ''}" aria-pressed="${(S.cfilter ?? 'all') === k}">${label}</button>`)}</div>
      </div>
    </div>
    ${kpis(v)}
    <div class="clients">
      <nav class="card clist" id="clist" aria-label="Clients">${clientList(v, S, cur)}</nav>
      <div class="detail" id="cdetail">${detail(cur, v, S)}</div>
    </div>`;
}

/** Re-draw only the list (typing in the search box keeps its focus). */
export function redrawList(v, S) {
  const el = $('#clist');
  if (el && v?.clients) setHtml(el, clientList(v, S, pickClient(v, S.jump)));
}

export const clientsPage = { html };
