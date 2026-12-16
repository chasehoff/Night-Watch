// Page templates. Each page has html(v, S) that returns markup and draw(v, S) that paints charts after it is in the DOM.
import { $, $$, h, ic, plural, fmtNum, fmtTime, fmtDate, fmtDateTime, fmtWhen, fmtAgo, fmtSpan, fmtMs, fmtGB, fmtUptime, fmtRate, lastNum, RANGE_LABEL, STEP_LABEL } from './util.js';
import { areaChart, barChart, spark, ring, drawMap, tipAttr } from './charts.js';
import { device } from './wall.js';

export const RISKY = { 21: 'FTP', 23: 'Telnet', 2323: 'Telnet', 445: 'SMB', 3389: 'Remote Desktop', 5900: 'VNC', 1883: 'MQTT', 7547: 'TR-069' };
export const SEV_BADGE = { crit: 'b-crit', serious: 'b-serious', warn: 'b-warn', confirm: 'b-violet' };
const TONE_DOT = { good: 'live', warn: 'warn', serious: 'serious', crit: 'crit', mute: 'idle' };
const TONE_BADGE = { good: 'b-good', warn: 'b-warn', serious: 'b-serious', crit: 'b-crit', mute: 'b-mute' };
const KIND_DOT = { crit: 'crit', warn: 'warn', good: 'good', info: 'info', plain: 'mute' };
export const CTR_STATE = {
  h: { label: 'Healthy', color: 'rgba(12,163,12,.55)' },
  r: { label: 'No health check', color: 'rgba(57,135,229,.45)' },
  s: { label: 'Starting', color: 'rgba(250,178,25,.35)' },
  u: { label: 'Unhealthy', color: '#fab219' },
  x: { label: 'Restarting', color: '#d03b3b' },
  e: { label: 'Stopped', color: 'rgba(255,255,255,.16)' },
};
const C = { blue: '#3987e5', violet: '#9085e9', green: '#199e70' };

const range = (S) =>
  h`<div class="seg" role="group" aria-label="Time range">${['1h', '24h', '7d', '30d'].map((r) => h`<button type="button" data-range="${r}" class="${r === S.range ? 'on' : ''}" aria-pressed="${r === S.range}">${r}</button>`)}</div>`;
const legend = (items) => h`<div class="legend">${items.map(([label, color]) => h`<span><i style="background:${color}"></i>${label}</span>`)}</div>`;
const note = (icon, text) => h`<div class="note">${ic(icon)}<span>${text}</span></div>`;
const empty = (icon, title, text, extra = '', good = false) => h`<div class="empty${good ? ' good' : ''}">${ic(icon)}<b>${title}</b>${text ? h`<span>${text}</span>` : ''}${extra}</div>`;
const shell = (s) => (s ? s.split('/').pop() : '—');
const lastOctets = (ip) => ip ?? '—';

export function actionButton(f, a, i) {
  return h`<button type="button" class="btn${a.primary ? ' primary' : ''}" data-act="fa" data-key="${f.key}" data-i="${i}">${a.label}</button>`;
}
function worstTone(findings) {
  const open = findings.filter((f) => f.sev !== 'confirm');
  if (open.some((f) => f.sev === 'crit')) return 'crit';
  if (open.some((f) => f.sev === 'serious')) return 'serious';
  if (open.length) return 'warn';
  return 'good';
}
function greeting(now) {
  const hr = new Date(now).getHours();
  return hr >= 5 && hr < 12 ? 'Good morning' : hr >= 12 && hr < 17 ? 'Good afternoon' : hr >= 17 && hr < 22 ? 'Good evening' : 'Good night';
}
function feedItem(a, now) {
  const area = a.area && !String(a.detail ?? '').includes(a.area) ? a.area : '';
  const m = [a.detail, area].filter(Boolean).join(' · ');
  return h`<div class="fi"><time title="${fmtDateTime(a.t)}">${fmtWhen(a.t, now)}</time><div class="rail"><span class="dot ${KIND_DOT[a.kind] ?? 'mute'}"></span></div><div><div class="t">${a.title}</div>${m ? h`<div class="m">${m}</div>` : ''}</div></div>`;
}
export const feed = (items, now) => (items.length ? h`<div class="feed">${items.map((a) => feedItem(a, now))}</div>` : empty('history', 'Nothing yet', 'Events show up here as Night Watch sees them.'));

// ============================== OVERVIEW ==============================
function hero(v) {
  const tone = worstTone(v.findings);
  const n = v.counts.open;
  const orb = (key, name, href) => {
    const o = v.orbs[key];
    return h`<div class="orb" role="link" tabindex="0" data-act="go" data-href="${href}"><span class="dot ${TONE_DOT[o.tone]}"></span><b>${name}</b><span class="muted">${o.sub}</span><span class="r badge ${TONE_BADGE[o.tone]}">${o.label}</span></div>`;
  };
  return h`<div class="card hero s4 tone-${tone}">
    <div><div class="dim" style="font-size:13px;margin-bottom:8px">${n ? 'Needs your attention' : 'All quiet'}</div>
    <div class="heronum">${n}<small>${n === 1 ? 'open issue' : 'open issues'}</small></div></div>
    <div class="orbs">${orb('home', 'Home', '#overview/home')}${orb('dedi', 'Dedi', '#overview/dedi')}${orb('sites', 'Client sites', '#overview/sites')}</div>
  </div>`;
}
function attention(v) {
  const list = [...v.findings.filter((f) => f.sev !== 'confirm'), ...v.findings.filter((f) => f.sev === 'confirm')].slice(0, 4);
  const more = v.findings.length - list.length;
  const body = list.length
    ? h`<div class="att">${list.map((f) => {
        const a = f.actions?.[0];
        const meta = f.meta ?? f.detail;
        return h`<div class="ai"><div class="sev ${f.sev}">${ic(f.icon)}</div><div style="min-width:0"><div class="t">${f.short ?? f.title}</div><div class="m"${tipAttr(h`<div style="max-width:340px">${f.detail}</div>`)}>${meta} · ${f.scope}</div></div>${a ? actionButton(f, a, 0) : h`<span></span>`}</div>`;
      })}</div>`
    : empty('shield-check', 'Nothing needs you right now', 'Every check passed on the last run.', '', true);
  return h`<div class="card s8">
    <div class="ch"><div class="ct">${ic('siren')}Attention</div><a class="link" href="#security">${more > 0 ? `${more} more in Security` : 'Open security'}${ic('arrow-up-right')}</a></div>
    ${body}
  </div>`;
}
function kpi(icon, label, value, unit, detail, sparkKey) {
  return h`<div class="card kpi s2"><div class="l">${ic(icon)}${label}</div><div class="v">${value}${unit ? h`<small>${unit}</small>` : ''}</div><div class="d">${detail}</div><svg class="spark" data-spark="${sparkKey}" aria-hidden="true"></svg></div>`;
}
function kpis(v) {
  const p = v.home.probe;
  const s = v.dedi.sample;
  const info = v.dedi.info;
  const root = info?.disks?.find((d) => d.path === '/');
  const lat = p?.online ? p.latency?.ms : null;
  return h`
    ${kpi('activity', 'Home latency', lat == null ? '—' : Math.round(lat), lat == null ? '' : 'ms', !p ? 'No probe yet' : !p.online ? `Probe offline ${fmtAgo(p.receivedAt, v.now).replace(' ago', '')}` : `${Math.round((p.latency?.loss ?? 0) * 100)}% loss · to ${p.latency?.target ?? '—'}`, 'lat')}
    ${kpi('wifi', 'Devices online', p ? v.home.online : '—', '', !p ? 'Install the home probe' : v.home.newToday ? `${v.home.newToday} new today` : `${plural(v.home.devices.length, 'device')} known`, 'online')}
    ${kpi('cpu', 'Dedi CPU', s?.cpu == null ? '—' : Math.round(s.cpu), s?.cpu == null ? '' : '%', info ? `${info.cores} cores · load ${s?.load?.toFixed(2) ?? '—'}` : 'No data yet', 'cpu')}
    ${kpi('memory-stick', 'Memory', s?.memGB == null ? '—' : Math.round(s.memGB), info ? `/ ${Math.round(info.memTotalB / 1e9)} GB` : '', s?.mem == null ? '—' : `${Math.round(s.mem)}% used`, 'mem')}
    ${kpi('hard-drive', 'Disk', root ? Math.round(root.pct) : '—', root ? '%' : '', root ? `${fmtGB(root.usedB)} of ${fmtGB(root.totalB)} GB` : 'No data yet', 'disk')}
    ${kpi('globe', 'Client sites', v.sites.rows.length ? v.sites.up : '—', v.sites.rows.length ? `/ ${v.sites.count} up` : '', v.sites.fastest != null ? `fastest ${fmtMs(v.sites.fastest)}` : v.sites.error ? 'Site config unreadable' : 'Waiting for checks', 'sites')}
  `;
}
function dediCards(v) {
  const info = v.dedi.info;
  const other = (info?.disks ?? []).filter((d) => d.path !== '/').sort((a, b) => b.pct - a.pct)[0];
  const third = other ? h`<div>${other.path}<b>${Math.round(other.pct)}%</b></div>` : h`<div>Load<b>${info?.load?.[0]?.toFixed(2) ?? '—'}</b></div>`;
  const inNow = lastNum(v.dedi.series.netIn);
  const outNow = lastNum(v.dedi.series.netOut);
  return h`
    <div class="card s8 sect" id="dedi">
      <div class="ch"><div class="ct">${ic('server')}Dedi resources</div>${legend([['CPU', C.blue], ['Memory', C.violet]])}</div>
      <div class="statrow"><div>Uptime<b>${fmtUptime(info?.uptimeS)}</b></div><div>Peak CPU<b>${v.dedi.peakCpu == null ? '—' : `${Math.round(v.dedi.peakCpu)}%`}</b></div>${third}<div>Host<b class="mono" style="font-size:15px;padding-top:3px">${info?.ip ?? '—'}</b></div></div>
      <div class="chart" id="resChart"></div>
      ${v.dedi.deploys.length ? note('rocket', `Dashed lines are deploys · ${plural(v.dedi.deploys.length, 'deploy')} in the ${RANGE_LABEL[v.range]}`) : ''}
    </div>
    <div class="card s4">
      <div class="ch"><div class="ct">${ic('arrow-down-up')}Dedi network</div>${legend([['In', C.blue], ['Out', C.green]])}</div>
      <div class="statrow"><div>In now<b>${fmtRate(inNow)} <small class="muted" style="font-size:12px;font-weight:500">Mb/s</small></b></div><div>Out now<b>${fmtRate(outNow)} <small class="muted" style="font-size:12px;font-weight:500">Mb/s</small></b></div></div>
      <div class="chart sm" id="netChart"></div>
      ${note('info', `Each point is a ${STEP_LABEL(v.step)} average`)}
    </div>`;
}
function homeCard(v) {
  const p = v.home.probe;
  const unnamed = v.home.devices.filter((d) => !d.named && !d.router && !d.self).length;
  return h`<div class="card s6 sect" id="home">
    <div class="ch"><div class="ct">${ic('house-wifi')}Home network</div>${p?.net?.cidr ? h`<span class="badge b-mute mono">${p.net.cidr}</span>` : ''}</div>
    ${p ? h`<div class="map" id="map"></div>${note('tag', unnamed ? `${plural(unnamed, 'device')} without a name · click one to name it` : 'Hover a device for details, click to rename it')}` : h`<div class="map">${empty('house-wifi', 'No home probe yet', 'Install the probe on a PC at home to map your network and scan the dedi from outside.', h`<button type="button" class="btn primary" data-act="probe-token">Set up the probe</button>`)}</div>`}
  </div>`;
}
function containersCard(v) {
  const cs = v.dedi.containers;
  const bad = cs.filter((c) => ['x', 'u', 's'].includes(c.state)).slice(0, 5);
  const badge = (c) => (c.state === 'x' ? h`<span class="badge b-crit">Restarting</span>` : c.state === 'u' ? h`<span class="badge b-warn">Unhealthy${c.unhealthySince ? ` ${fmtSpan(v.now - c.unhealthySince)}` : ''}</span>` : h`<span class="badge b-warn">Starting</span>`);
  return h`<div class="card s6">
    <div class="ch"><div class="ct">${ic('boxes')}Containers</div><span class="muted num" style="font-size:12px">${cs.length} total</span></div>
    ${cs.length
      ? h`<div class="cells">${cs.map((c) => h`<div class="cell ${c.state === 'h' ? '' : c.state}" role="button" tabindex="-1" data-act="modal" data-modal="logs:${c.id}"${tipAttr(h`<div class="mono" style="margin-bottom:3px">${c.name}</div><div class="muted">${CTR_STATE[c.state]?.label ?? c.state}${c.project ? ` · ${c.project}` : ''}</div>`)}></div>`)}</div>
        ${legend(Object.entries(CTR_STATE).filter(([k]) => v.dedi.counts[k]).map(([k, s]) => [`${s.label} ${v.dedi.counts[k]}`, s.color]))}
        <div class="plist" style="margin-top:16px">${bad.length
          ? bad.map((c) => h`<div class="pitem click" role="button" tabindex="0" data-act="modal" data-modal="logs:${c.id}"><span class="dot ${c.state === 'x' ? 'crit' : 'warn'}"${c.state === 'x' ? ' style="animation:pulsecrit 1.6s infinite"' : ''}></span><span class="mono">${c.name}</span><span class="r">${c.ports?.[0] ? h`<span class="muted mono">:${c.ports[0].port}</span>` : ''}${badge(c)}</span></div>`)
          : h`<div class="pitem"><span class="dot"></span>Nothing restarting or unhealthy</div>`}</div>
        ${v.dedi.hidden ? note('eye-off', `${plural(v.dedi.hidden, 'one-off or build container')} hidden`) : ''}`
      : empty('boxes', 'No containers reported', v.collector.t ? 'Docker sent an empty list.' : 'Waiting for the first report from the dedi.')}
  </div>`;
}
function sitesCard(v) {
  const s = v.sites;
  const rows = s.rows;
  const onHost = rows.length && rows.every((r) => r.onHost);
  const notes = [];
  if (onHost) notes.push(`All ${rows.length === 7 ? 'seven' : rows.length} are served from the dedi.`);
  if (s.slow) notes.push(`${plural(s.slow, 'site')} took over ${fmtMs(s.slowMs)} on the newest check.`);
  if (s.down) notes.push(`${plural(s.down, 'site')} down right now.`);
  return h`<div class="card s7 sect" id="sites">
    <div class="ch"><div class="ct">${ic('globe')}Client sites</div><a class="link" href="#clients">every 5 min · ${RANGE_LABEL[v.range]} · by client${ic('arrow-up-right')}</a></div>
    ${s.error ? h`<div class="banner">${ic('triangle-alert')}Can't read the site list.<span>${s.error}</span></div>` : ''}
    ${rows.length
      ? h`<div>${rows.map((r) => {
          const tone = r.down ? 'crit' : r.slow ? 'warn' : '';
          return h`<div class="site"${tipAttr(h`<div style="font-weight:500;margin-bottom:4px">${r.name}</div><div class="r"><span class="muted">URL</span><span>${r.url}</span></div><div class="r"><span class="muted">Status</span><span>${r.status}</span></div><div class="r"><span class="muted">Median</span><span class="num">${fmtMs(r.p50Ms)}</span></div><div class="r"><span class="muted">Checks</span><span class="num">${fmtNum(r.checks)}</span></div><div class="r"><span class="muted">Last check</span><span>${fmtAgo(r.lastCheckAt, v.now)}</span></div>`)}><div class="n"><span class="dot ${tone}"></span>${r.name}</div><div class="bars">${r.bars.map((b) => h`<i class="${b === 'ok' ? '' : b}"></i>`)}</div><div class="ms" style="color:${r.down ? 'var(--crit-ink)' : r.slow ? 'var(--warn-ink)' : 'var(--text-2)'}">${r.down ? 'down' : fmtMs(r.lastMs)}</div><div class="up muted">${r.uptimePct == null ? '—' : `${r.uptimePct >= 99.95 ? 100 : r.uptimePct.toFixed(1)}%`}</div></div>`;
        })}</div>
        ${notes.length ? note('info', notes.join(' ')) : ''}`
      : s.error ? '' : empty('globe', 'No site checks yet', 'The site monitor writes results every five minutes.')}
  </div>`;
}
function activityCard(v) {
  return h`<div class="card s5">
    <div class="ch"><div class="ct">${ic('history')}Activity</div>${v.activity.length > 6 ? h`<a class="link" role="button" tabindex="0" data-act="modal" data-modal="events">All events${ic('arrow-up-right')}</a>` : ''}</div>
    ${feed(v.activity.slice(0, 6), v.now)}
  </div>`;
}

const overview = {
  html(v, S) {
    const now = v.now;
    const d = new Date(now);
    const dateTxt = d.toLocaleDateString('en-US', { weekday: 'long', month: 'long', day: 'numeric' });
    const fresh = v.collector.t && now - v.collector.t < 2 * 60000;
    const status = !v.collector.t ? 'waiting for the first report from the dedi' : fresh ? 'everything checked in the last minute' : `dedi last reported ${fmtAgo(v.collector.t, now)}`;
    return h`<section class="page on" id="overview">
      <div class="top">
        <div><h1>${greeting(now)}</h1><div class="sub">${dateTxt} · ${fmtTime(now)} · ${status}</div></div>
        <div class="tools">
          <div class="kbd" role="button" tabindex="0" data-act="palette">${ic('search')}Search devices, ports…<span>Ctrl K</span></div>
          ${range(S)}
          <div class="chip"><span class="dot ${v.collector.stale ? 'warn' : 'live'}"></span>${v.collector.stale ? 'Stale' : 'Live'}</div>
        </div>
      </div>
      ${!v.collector.t ? h`<div class="banner">${ic('hourglass')}No report from the dedi yet.<span>The collector runs every minute. If this stays, check <code>systemctl status nightwatch-collect.timer</code>.</span></div>` : v.collector.stale ? h`<div class="banner crit">${ic('circle-alert')}The dedi stopped reporting ${fmtAgo(v.collector.t, now)}.<span>Numbers below are from then.</span></div>` : ''}
      <div class="grid">
        ${hero(v)}
        ${attention(v)}
        ${kpis(v)}
        ${dediCards(v)}
        ${homeCard(v)}
        ${containersCard(v)}
        ${sitesCard(v)}
        ${activityCard(v)}
      </div>
    </section>`;
  },
  draw(v) {
    const sparks = { lat: v.home.series.lat, online: v.home.series.online, cpu: v.dedi.series.cpu, mem: v.dedi.series.mem, disk: v.dedi.series.disk, sites: v.sites.latency };
    for (const svg of $$('svg[data-spark]')) spark(svg, sparks[svg.dataset.spark], C.blue);
    const ds = v.dedi.series;
    const common = { t: ds.t, range: v.range, step: v.step };
    const res = $('#resChart');
    if (res) areaChart(res, { ...common, series: [{ name: 'CPU', color: C.blue, data: ds.cpu }, { name: 'Memory', color: C.violet, data: ds.mem, fill: 0.14 }], max: 100, unit: '%', markers: v.dedi.deploys.map((d) => ({ t: d.t, label: d.title })) });
    const net = $('#netChart');
    if (net) areaChart(net, { ...common, series: [{ name: 'In', color: C.blue, data: ds.netIn }, { name: 'Out', color: C.green, data: ds.netOut, fill: 0.14 }], unit: ' Mb/s', fmt: fmtRate, ticks: 3, minMax: 0.5 });
    const map = $('#map');
    if (map) drawMap(map, v.home, v.now);
  },
};

// ============================== SECURITY ==============================
const PORT_STATE = {
  bypass: 'Docker publishes it ahead of UFW, so it answers from anywhere',
  open: 'Open, and UFW is off',
  allowed: 'Allowed in UFW',
  pinned: 'Published on one address on purpose',
  accepted: 'You marked it as expected',
  blocked: 'Listening, but UFW blocks it',
};
const PORT_STATE_DOCKER_USER = {
  allowed: 'Let through by a DOCKER-USER rule',
  blocked: 'Listening, but a DOCKER-USER rule drops it',
};
const portState = (p) => (p.by === 'docker-user' && PORT_STATE_DOCKER_USER[p.cls]) || PORT_STATE[p.cls];
function portChip(p) {
  const bad = p.cls === 'bypass' || p.cls === 'open';
  const reach = p.reachable === true ? 'Answered a scan from home' : p.reachable === false ? "Didn't answer a scan from home" : 'Not tested from outside';
  const tip = h`<div style="font-weight:500;margin-bottom:4px">${p.proto.toUpperCase()} ${p.port} · ${p.what}</div><div class="muted">${portState(p)}</div><div class="muted">${reach}</div>${p.container ? h`<div class="mono muted" style="margin-top:4px">${p.container.name}</div>` : ''}`;
  const what = p.what.length > 26 ? `${p.what.slice(0, 24)}…` : p.what;
  return h`<span class="port ${bad ? 'bad' : 'ok'}${p.reachable === false && !bad ? ' dim' : ''}"${tipAttr(tip)}><span class="dot ${bad ? 'crit' : p.cls === 'accepted' ? 'mute' : ''}"></span><b>${p.port}${p.proto === 'udp' ? '/udp' : ''}</b><span class="muted">${what}</span></span>`;
}
function reachableCard(v) {
  const sec = v.security;
  const visible = sec.ports.filter((p) => p.cls !== 'blocked');
  const bad = visible.filter((p) => p.cls === 'bypass' || p.cls === 'open');
  const good = visible.filter((p) => !bad.includes(p));
  const blocked = sec.ports.length - visible.length;
  const scan = sec.dediScan;
  const dediSub = scan ? `Scanned from home ${fmtAgo(scan.t, v.now)} · ${plural(scan.open.length, 'open TCP port')}` : v.home.probe ? 'Waiting for the probe to scan it from home' : 'Install the home probe to scan it from outside';
  const hs = sec.homeScan;
  const homeSub = hs ? (hs.open.length ? `Scanned from the dedi ${fmtAgo(hs.t, v.now)} · open: ${hs.open.join(', ')}` : `Scanned from the dedi ${fmtAgo(hs.t, v.now)} · no open ports · catches UPnP port forwards`) : sec.homeIp ? 'Waiting for the first scan from the dedi' : 'Needs the home probe to learn your home IP';
  return h`<div class="card s8">
    <div class="ch"><div class="ct">${ic('radio-tower')}Reachable from the internet</div><span class="muted" style="font-size:12px">Each side scans the other from outside</span></div>
    <div class="exp">
      <div>
        <div class="host"><div class="hosticon">${ic('server')}</div><div><b>Dedi</b> <span class="mono muted">${sec.dediHost ?? ''}</span><div class="muted" style="font-size:12px">${dediSub}</div></div>${bad.length ? h`<span class="badge b-crit" style="margin-left:auto">${bad.length} unexpected</span>` : h`<span class="badge b-good" style="margin-left:auto">As expected</span>`}</div>
        ${bad.length ? h`<div class="portgroup">Not blocked by the firewall</div><div class="ports">${bad.map(portChip)}</div>` : ''}
        ${good.length ? h`<div class="portgroup">Expected</div><div class="ports">${good.map(portChip)}</div>` : ''}
        ${!sec.ports.length ? h`<div class="muted" style="font-size:13px">${v.collector.t ? 'Nothing listens on a public address.' : 'Waiting for the first report from the dedi.'}</div>` : ''}
        ${blocked ? note('shield', `${plural(blocked, 'other port')} listening but blocked by the firewall`) : ''}
      </div>
      <div style="border-top:1px solid var(--line);padding-top:16px">
        <div class="host" style="margin-bottom:0"><div class="hosticon">${ic('house')}</div><div><b>Home</b> <span class="mono muted">${sec.homeIp ?? ''}</span><div class="muted" style="font-size:12px">${homeSub}</div></div>${hs ? (hs.open.length ? h`<span class="badge b-crit" style="margin-left:auto">${hs.open.length} open</span>` : h`<span class="badge b-good" style="margin-left:auto">Closed</span>`) : h`<span class="badge b-mute" style="margin-left:auto">Not scanned</span>`}</div>
      </div>
    </div>
  </div>`;
}
const CHECK_ICON = { pass: ['circle-check', 'var(--good-ink)'], warn: ['triangle-alert', 'var(--warn-ink)'], crit: ['circle-x', 'var(--crit-ink)'], confirm: ['circle-help', '#c3bcf5'] };
function checksCard(v, S) {
  const r = v.ring;
  const order = { crit: 0, warn: 1, confirm: 2, pass: 3 };
  const all = [...v.checks].sort((a, b) => order[a.state] - order[b.state]);
  const limit = S.checksOpen ? all.length : Math.max(7, all.filter((c) => c.state !== 'pass').length);
  const shown = all.slice(0, limit);
  const rest = all.length - shown.length;
  const leg = [[r.crit, 'critical', '#d03b3b'], [r.warn, r.warn === 1 ? 'warning' : 'warnings', '#fab219'], [r.confirm, 'to confirm', '#9085e9'], [r.pass, 'passing', '#0ca30c']].filter(([n], i) => n || i === 3);
  return h`<div class="card s4">
    <div class="ch"><div class="ct">${ic('shield-check')}Checks</div></div>
    <div style="display:flex;gap:18px;align-items:center;margin-bottom:16px">
      <div class="ring"><svg viewBox="0 0 36 36" id="ring" aria-hidden="true"></svg><div class="c"><b class="num">${r.pass}<span style="font-size:18px;color:var(--text-3)">/${r.total}</span></b><span>passing</span></div></div>
      <div class="legend" style="flex-direction:column;gap:8px">${leg.map(([n, l, c]) => h`<span><i style="background:${c}"></i>${n} ${l}</span>`)}</div>
    </div>
    <div class="checks">${shown.map((c) => {
      const [icon, color] = CHECK_ICON[c.state] ?? CHECK_ICON.pass;
      return h`<div${c.detail ? tipAttr(h`<div style="max-width:300px">${c.detail}</div>`) : ''}>${ic(icon, `color:${color}`)}<span>${c.label}</span></div>`;
    })}
    ${rest > 0 ? h`<div class="more" role="button" tabindex="0" data-act="checks-more">+${rest} more passing</div>` : S.checksOpen && all.length > 7 ? h`<div class="more" role="button" tabindex="0" data-act="checks-more">Show fewer</div>` : ''}</div>
  </div>`;
}
export const findDomId = (key) => `find-${String(key).replace(/[^a-z0-9]+/gi, '-')}`;
export function findingRow(f, now) {
  return h`<div class="find" id="${findDomId(f.key)}">
    <div class="stripe st-${f.sev}"></div>
    <div class="sev ${f.sev}">${ic(f.icon)}</div>
    <div style="min-width:0"><div class="t">${f.title} <span class="badge ${SEV_BADGE[f.sev]}">${f.badge}</span><span class="badge b-mute">${f.scope}</span></div><div class="m">${f.detail}</div>${f.ago?.t ? h`<div class="when">${f.ago.prefix ?? ''} ${fmtAgo(f.ago.t, now)}</div>` : ''}</div>
    <div class="acts">${(f.actions ?? []).map((a, i) => actionButton(f, a, i))}</div>
  </div>`;
}
const KIND_LABEL = { port: 'Port', login: 'SSH login', sock: 'Listening program', dev: 'Home device', lanport: 'Device port', homeport: 'Home port', fw: 'Firewall', ssh: 'SSH setting', accounts: 'Accounts', keys: 'SSH keys', devices: 'Home devices', 'device-name': 'Named device' };
function acceptedRow(a, now) {
  return h`<div class="accepted-row">${ic('circle-check')}<div style="min-width:0"><div>${a.label}</div><div class="sub2 muted" style="font-size:12px">${KIND_LABEL[a.kind] ?? 'Accepted'}${a.t ? ` · ${fmtWhen(a.t, now)}` : ''}</div></div><div class="r">${a.undoable === false ? '' : h`<button type="button" class="btn sm ghost" data-act="unaccept" data-key="${a.key}" data-label="${a.label}">Undo</button>`}</div></div>`;
}
function findingsCard(v, S) {
  const tab = S.findTab;
  const tabs = [['open', `Open ${v.findings.length}`], ['accepted', `Accepted ${v.accepted.length}`], ['all', 'All']];
  const findings = v.findings.map((f) => findingRow(f, v.now));
  const accepted = v.accepted.map((a) => acceptedRow(a, v.now));
  let body;
  if (tab === 'accepted') body = accepted.length ? accepted : empty('list-checks', 'Nothing accepted yet', 'When you mark something as expected it moves here, and you can undo it.');
  else if (tab === 'all') body = findings.length || accepted.length ? h`${findings}${accepted.length ? h`<div class="portgroup" style="margin-top:18px">Accepted</div>${accepted}` : ''}` : empty('shield-check', 'Nothing to show', '', '', true);
  else body = findings.length ? findings : empty('shield-check', 'No open findings', 'Night Watch flags anything new and pushes the important ones to your phone.', '', true);
  return h`<div class="card s12">
    <div class="ch"><div class="ct">${ic('list-checks')}Findings</div><div class="seg" role="tablist">${tabs.map(([k, l]) => h`<button type="button" role="tab" aria-selected="${tab === k}" class="${tab === k ? 'on' : ''}" data-act="find-tab" data-tab="${k}">${l}</button>`)}</div></div>
    ${body}
  </div>`;
}
function sshCard(v) {
  const s = v.security.ssh;
  const f2b = v.security.fail2ban?.active;
  const txt = s.passwordOff === true ? `Harmless while password login is off.${f2b ? ' fail2ban is banning repeat offenders.' : ' fail2ban would quiet the log.'}` : s.passwordOff === false ? 'Password login is on, so these guesses could work. Turn it off in sshd_config.' : 'Waiting for the SSH settings from the dedi.';
  return h`<div class="card s7">
    <div class="ch"><div class="ct">${ic('shield-x')}Failed SSH attempts</div><span class="muted num" style="font-size:12px">${fmtNum(s.fail24h)} in 24 h${s.fail24h ? ' · bots' : ''}</span></div>
    <div class="chart sm" id="sshChart"></div>
    ${note(s.passwordOff === false ? 'triangle-alert' : 'info', txt)}
  </div>`;
}
function loginsCard(v) {
  const g = v.security.ssh.loginGroups;
  return h`<div class="card s5">
    <div class="ch"><div class="ct">${ic('log-in')}SSH logins this week</div></div>
    ${g.length
      ? h`<div class="table-wrap"><table><thead><tr><th>From</th><th>User</th><th style="text-align:right">Logins</th></tr></thead><tbody>${g.map((x) => h`<tr class="${x.fresh ? 'fresh' : ''}"><td><span class="mono">${x.ip}</span><div class="sub2">${x.label} · last ${fmtWhen(x.last, v.now)}</div>${x.fresh ? h`<button type="button" class="btn sm" style="margin-top:6px" data-act="accept" data-key="login:${x.ip}" data-label="SSH logins from ${x.ip}">It was me</button>` : ''}</td><td>${x.user}</td><td style="text-align:right" class="num">${fmtNum(x.n)}</td></tr>`)}</tbody></table></div>`
      : empty('log-in', 'No SSH logins this week', '')}
    ${note('bell', 'A login from any other IP sends a push')}
  </div>`;
}
const LOUD_GROUPS = new Set(['sudo', 'docker', 'wheel', 'adm', 'root', 'lxd']);
function accountsCard(v) {
  const acc = v.security.accounts;
  return h`<div class="card s6">
    <div class="ch"><div class="ct">${ic('users')}Accounts and keys</div><span class="badge b-mute">Dedi</span></div>
    ${acc.length
      ? h`<div class="table-wrap"><table><thead><tr><th>Account</th><th>Shell</th><th>Groups</th><th style="text-align:right">Keys</th></tr></thead><tbody>${acc.map((a) => {
          const loud = (a.groups ?? []).filter((g) => LOUD_GROUPS.has(g));
          const quiet = (a.groups ?? []).filter((g) => !LOUD_GROUPS.has(g) && g !== a.user);
          const unconfirmedKeys = a.keys.filter((k) => k.confirmed === false).length;
          return h`<tr class="${a.confirmed === false ? 'new' : ''}"><td><span class="mono">${a.user}</span>${a.confirmed === false ? h` <span class="badge b-violet">New</span>` : ''}</td><td class="muted">${shell(a.shell)}</td><td>${a.uid === 0 ? h`<span class="muted">uid 0</span> ` : ''}${loud.map((g) => h`<span class="badge b-mute">${g}</span> `)}${quiet.length ? h`<span class="muted">${quiet.slice(0, 3).join(', ')}${quiet.length > 3 ? '…' : ''}</span>` : ''}${!a.homeExists ? h` <span class="badge b-warn">No home folder</span>` : ''}${!loud.length && !quiet.length && a.uid !== 0 && a.homeExists ? h`<span class="muted">—</span>` : ''}</td><td style="text-align:right" class="num">${a.keys.length ? h`<a class="link" role="button" tabindex="0" data-act="modal" data-modal="keys" style="justify-content:flex-end;font-size:13px;color:var(--text);text-decoration:underline dotted;text-underline-offset:3px" aria-label="Review ${plural(a.keys.length, 'key')} for ${a.user}">${a.keys.length}${unconfirmedKeys ? h` <span class="badge b-violet">${unconfirmedKeys} new</span>` : ''}</a>` : h`<span class="muted">0</span>`}</td></tr>`;
        })}</tbody></table></div>`
      : empty('users', 'No account list yet', 'Waiting for the first report from the dedi.')}
  </div>`;
}
function devicesCard(v) {
  const p = v.home.probe;
  const devs = v.home.devices;
  const portCell = (d) => {
    const risky = d.ports.filter((x) => RISKY[x]);
    const other = d.ports.filter((x) => !RISKY[x]);
    if (!d.ports.length) return d.isNew ? h`<span class="badge b-warn">New</span>` : h`<span class="muted">none</span>`;
    return h`${risky.map((x) => h`<span class="badge b-warn">${x} ${RISKY[x]}</span> `)}${other.length ? h`<span class="muted mono">${other.join(', ')}</span>` : ''}`;
  };
  return h`<div class="card s6 sect" id="devices">
    <div class="ch"><div class="ct">${ic('router')}Home devices</div><span class="muted" style="font-size:12px">${p ? `${v.home.online} of ${devs.length} online · risky ports checked hourly` : 'Needs the home probe'}</span></div>
    ${devs.length
      ? h`<div class="table-wrap"><table><thead><tr><th>Device</th><th>IP</th><th>Open ports</th><th></th></tr></thead><tbody>${devs.map((d) => h`<tr class="${d.isNew ? 'new' : ''} ${d.online ? '' : 'devoff'}"><td><span class="devname">${ic(d.icon)}<span>${d.name ?? d.hostname ?? 'Unknown device'}${d.notMine ? h` <span class="badge b-crit">Not mine</span>` : ''}</span></span>${!d.online ? h`<div class="sub2">last seen ${fmtAgo(d.lastSeen, v.now)}</div>` : d.privateMac && !d.named ? h`<div class="sub2">Private MAC · likely a phone</div>` : !d.name && d.hostname ? '' : ''}</td><td class="mono muted">${lastOctets(d.ip)}</td><td>${portCell(d)}</td><td style="text-align:right">${d.isNew || (!d.named && !d.router && !d.self) ? h`<button type="button" class="btn${d.isNew ? ' primary' : ''} sm" data-act="name-device" data-mac="${d.mac}">Name it</button>` : h`<button type="button" class="iconbtn" style="display:inline-grid" data-act="name-device" data-mac="${d.mac}" aria-label="Rename ${d.name ?? d.ip}">${ic('pencil')}</button>`}</td></tr>`)}</tbody></table></div>`
      : p ? empty('router', 'No devices found yet', 'The probe sweeps your network every few minutes.') : empty('house-wifi', 'No home probe yet', 'The probe finds devices on your Wi-Fi and checks them for risky open ports.', h`<button type="button" class="btn primary" data-act="probe-token">Set up the probe</button>`)}
  </div>`;
}

const security = {
  html(v, S) {
    const lastScan = Math.max(v.security.dediScan?.t ?? 0, v.security.homeScan?.t ?? 0) || null;
    const asked = v.requests?.scanAt && v.now - v.requests.scanAt < 5 * 60000 && (!lastScan || lastScan < v.requests.scanAt);
    return h`<section class="page on" id="security">
      <div class="top">
        <div><h1>Security</h1><div class="sub">New things are compared against what you've already accepted. Approve once and it stops alerting.</div></div>
        <div class="tools"><div class="chip">${ic('scan-line', 'width:14px;height:14px')}${lastScan ? `Last full scan ${fmtAgo(lastScan, v.now)}` : 'No full scan yet'}</div><button type="button" class="btn" data-act="scan"${asked ? ' disabled' : ''}>${asked ? 'Scan requested…' : 'Run scan now'}</button></div>
      </div>
      <div class="grid">
        ${reachableCard(v)}
        ${checksCard(v, S)}
        ${findingsCard(v, S)}
        ${sshCard(v)}
        ${loginsCard(v)}
        ${accountsCard(v)}
        ${devicesCard(v)}
      </div>
    </section>`;
  },
  draw(v) {
    const r = $('#ring');
    if (r) ring(r, v.ring);
    const ssh = $('#sshChart');
    if (ssh) barChart(ssh, v.security.ssh.failHours24, { color: C.blue, label: 'Failed attempts' });
  },
};

// ============================== ALERTS ==============================
const SEV_TEXT = {
  crit: ['Critical', 'Ports open to the internet, the dedi going quiet, a site down'],
  serious: ['Serious', 'Containers stuck restarting, new SSH logins from somewhere new'],
  warn: ['Warnings', 'Pending updates, unhealthy containers, new devices'],
};
const toggle = (key, checked, title, small, disabled = false) =>
  h`<label class="toggle"><span class="tl">${title}${small ? h`<small>${small}</small>` : ''}</span><span class="switch"><input type="checkbox" data-set="${key}"${checked ? ' checked' : ''}${disabled ? ' disabled' : ''}><i></i></span></label>`;
const alerts = {
  html(v) {
    const st = v.alerts.settings;
    const push = v.push;
    const queued = v.requests?.testPushAt && v.now - v.requests.testPushAt < 90000;
    return h`<section class="page on" id="alerts">
      <div class="top"><div><h1>Alerts</h1><div class="sub">Pushes go to your phone through ntfy. Pick what's worth hearing about.</div></div></div>
      <div class="grid">
        <div class="card s6">
          <div class="ch"><div class="ct">${ic('smartphone')}Push</div>${push?.configured ? h`<span class="badge b-good">On</span>` : h`<span class="badge b-warn">Not set up</span>`}</div>
          ${push?.configured
            ? h`<p style="font-size:13px;color:var(--text-2);margin-bottom:14px">Sending through <span class="mono">${push.server}</span>. Changes here apply on the next check, within a minute.</p>`
            : h`<p style="font-size:13px;color:var(--text-2);margin-bottom:14px">Push isn't set up on the dedi. Add <span class="mono">NTFY_TOPIC</span> to <span class="mono">/etc/sitewatch/env</span> and the dashboard picks it up on the next run.</p>`}
          <button type="button" class="btn" data-act="test-push"${!push?.configured || queued ? ' disabled' : ''}>${ic('send')}${queued ? 'Test push queued…' : 'Send a test push'}</button>
        </div>
        <div class="card s6">
          <div class="ch"><div class="ct">${ic('moon')}Quiet hours</div></div>
          ${toggle('quiet.on', st.quiet.on, 'Hold pushes overnight', 'Critical alerts still come through')}
          <div class="formrow" style="margin-top:12px">
            <label class="field">From<input type="time" data-set="quiet.from" value="${st.quiet.from}"${st.quiet.on ? '' : ' disabled'}></label>
            <label class="field">To<input type="time" data-set="quiet.to" value="${st.quiet.to}"${st.quiet.on ? '' : ' disabled'}></label>
          </div>
          ${note('info', 'Held alerts are sent together when quiet hours end')}
        </div>
        <div class="card s6">
          <div class="ch"><div class="ct">${ic('signal')}Severity</div></div>
          ${Object.entries(SEV_TEXT).map(([k, [t, s]]) => toggle(`push.${k}`, st.push[k], t, s))}
        </div>
        <div class="card s6">
          <div class="ch"><div class="ct">${ic('list-filter')}What to alert on</div></div>
          ${Object.entries(v.alerts.categories).map(([k, label]) => toggle(`categories.${k}`, st.categories[k], label, ''))}
        </div>
        <div class="card s12">
          <div class="ch"><div class="ct">${ic('history')}Recent pushes</div><span class="muted" style="font-size:12px">${plural(v.alerts.log.length, 'push', 'pushes')}</span></div>
          ${v.alerts.log.length
            ? h`<div class="table-wrap"><table><thead><tr><th style="width:120px">When</th><th>Alert</th><th style="text-align:right">Result</th></tr></thead><tbody>${v.alerts.log.map((a) => h`<tr><td class="muted num">${fmtWhen(a.t, v.now)}${fmtWhen(a.t, v.now).includes(':') ? '' : h`<div class="sub2">${fmtTime(a.t)}</div>`}</td><td><div>${a.title}</div><div class="sub2">${a.message}</div></td><td style="text-align:right">${a.sent ? h`<span class="badge b-good">Sent</span>` : a.error ? h`<span class="badge b-crit"${tipAttr(a.error)}>Failed</span>` : h`<span class="badge b-mute">Held</span>`}</td></tr>`)}</tbody></table></div>`
            : empty('bell-off', 'No pushes yet', push?.configured ? 'Night Watch has had nothing to tell you.' : 'Set up push to get alerts on your phone.')}
        </div>
      </div>
    </section>`;
  },
};

// ============================== SETTINGS ==============================
const settings = {
  html(v) {
    const a = v.account ?? {};
    const p = v.home.probe;
    const canPasskey = Boolean(window.PublicKeyCredential);
    const info = v.dedi.info;
    return h`<section class="page on" id="settings">
      <div class="top"><div><h1>Settings</h1><div class="sub">Signed in as ${a.user ?? v.user ?? '—'}</div></div></div>
      <div class="grid">
        <div class="card s6">
          <div class="ch"><div class="ct">${ic('key-round')}Password</div>${a.passwordAt ? h`<span class="muted" style="font-size:12px">changed ${fmtWhen(a.passwordAt, v.now)}</span>` : ''}</div>
          <form class="form" id="pwForm" autocomplete="on">
            <input type="text" name="username" value="${a.user ?? ''}" autocomplete="username" hidden>
            <label class="field">Current password<input type="password" name="current" autocomplete="current-password" required></label>
            <label class="field">New password<input type="password" name="next" autocomplete="new-password" minlength="12" required></label>
            <label class="field">New password again<input type="password" name="confirm" autocomplete="new-password" minlength="12" required></label>
            <div class="err" id="pwErr" role="alert"></div>
            <div class="formrow"><button type="submit" class="btn primary">Change password</button><span class="muted" style="font-size:12px">At least 12 characters. Other sessions get signed out.</span></div>
          </form>
        </div>
        <div class="card s6">
          <div class="ch"><div class="ct">${ic('fingerprint-pattern')}Passkeys</div>${canPasskey ? h`<button type="button" class="btn sm" data-act="passkey-add">${ic('plus')}Add a passkey</button>` : ''}</div>
          ${(a.passkeys ?? []).length
            ? h`<div class="plist">${a.passkeys.map((k) => h`<div class="pitem">${ic('fingerprint-pattern', 'width:16px;height:16px;color:var(--text-3)')}<div style="min-width:0"><div>${k.name}</div><div class="sub2 muted" style="font-size:12px">Added ${fmtDate(k.created)} · ${k.lastUsed ? `used ${fmtAgo(k.lastUsed, v.now)}` : 'not used yet'}</div></div><span class="r"><button type="button" class="btn sm danger" data-act="passkey-del" data-id="${k.id}" data-name="${k.name}">Remove</button></span></div>`)}</div>`
            : empty('fingerprint-pattern', 'No passkeys yet', canPasskey ? 'Sign in with Windows Hello, Touch ID or your phone instead of typing the password.' : "This browser can't make passkeys.")}
        </div>
        <div class="card s6">
          <div class="ch"><div class="ct">${ic('monitor-smartphone')}Sessions</div></div>
          <p style="font-size:13px;color:var(--text-2);margin-bottom:14px">${plural(a.sessions ?? 1, 'session')} signed in.${a.sessionStarted ? ` This one started ${fmtAgo(a.sessionStarted, v.now)}.` : ''} Sessions last 30 days from the last visit.</p>
          <div class="formrow"><button type="button" class="btn" data-act="revoke-all"${(a.sessions ?? 1) <= 1 ? ' disabled' : ''}>Sign out other sessions</button><button type="button" class="btn ghost" data-act="logout">${ic('log-out')}Sign out</button></div>
        </div>
        <div class="card s6">
          <div class="ch"><div class="ct">${ic('tablet')}This device</div><a class="btn sm" href="#wall">${ic('tablet')}Open wall view</a></div>
          <label class="toggle"><span class="tl">Open in wall view<small>When Night Watch starts here, and again after 5 minutes without a touch. For a tablet on the wall.</small></span><span class="switch"><input type="checkbox" data-dev="start"${device.get('start') ? ' checked' : ''}><i></i></span></label>
          <label class="toggle"><span class="tl">Dim the wall view at night<small>11 PM to 6 AM by this device's clock. A new urgent alert brightens it.</small></span><span class="switch"><input type="checkbox" data-dev="night"${device.get('night') ? ' checked' : ''}><i></i></span></label>
          ${note('info', 'Saved in this browser only, so your other devices keep the normal dashboard')}
        </div>
        <div class="card s6">
          <div class="ch"><div class="ct">${ic('house-wifi')}Home probe</div>${!p ? h`<span class="badge b-mute">Not installed</span>` : p.online ? h`<span class="badge b-good">Reporting</span>` : h`<span class="badge b-warn">Offline</span>`}</div>
          <p style="font-size:13px;color:var(--text-2);margin-bottom:14px">${p ? `${p.host} · ${p.os} · last report ${fmtAgo(p.receivedAt, v.now)} · every ${p.intervalSec} s.` : 'A small script on a Windows PC at home that maps your network and scans the dedi from outside.'} ${a.probeTokenAt ? `Token made ${fmtWhen(a.probeTokenAt, v.now)}.` : 'No token made yet.'}</p>
          <button type="button" class="btn${p ? '' : ' primary'}" data-act="probe-token">${ic('refresh-cw')}${a.probeTokenAt ? 'Make a new probe token' : 'Make a probe token'}</button>
          ${a.probeTokenAt ? note('triangle-alert', 'A new token replaces the old one, so the probe stops reporting until you give it the new token') : ''}
        </div>
        <div class="card s6">
          <div class="ch"><div class="ct">${ic('database')}Data</div></div>
          <dl class="kv">
            <dt>Dedi last report</dt><dd>${v.collector.t ? `${fmtDateTime(v.collector.t)} · ${fmtAgo(v.collector.t, v.now)}` : 'Never'}</dd>
            <dt>Collector errors</dt><dd>${v.collector.errors.length ? v.collector.errors.map((e) => h`<div class="mono" style="font-size:12px;color:var(--warn-ink)">${typeof e === 'string' ? e : `${e.part ?? e.what ?? ''} ${e.error ?? e.message ?? JSON.stringify(e)}`}</div>`) : 'None'}</dd>
            <dt>Host</dt><dd>${info ? `${info.host} · ${info.os} · kernel ${info.kernel}` : '—'}</dd>
            <dt>Docker</dt><dd>${v.dedi.docker ? `${v.dedi.docker.version} (API ${v.dedi.docker.api})` : '—'}</dd>
            <dt>Security baseline</dt><dd>${v.security.baselineAt ? fmtDateTime(v.security.baselineAt) : 'Not set yet'}</dd>
            <dt>Home probe</dt><dd>${p ? `${p.host} v${p.version || '?'} · ${p.net?.localIp ?? '—'}` : 'Not installed'}</dd>
          </dl>
        </div>
      </div>
    </section>`;
  },
};

export const pages = { overview, security, alerts, settings };

/** Sidebar probe box. */
export function probeBox(v) {
  const p = v.home.probe;
  if (!p) return h`<div class="row"><span class="dot idle"></span>No home probe</div><b>Not installed</b><div class="row muted"><a class="link" role="button" tabindex="0" data-act="probe-token">Set it up${ic('arrow-up-right')}</a></div>`;
  return h`<div class="row"><span class="dot ${p.online ? 'live' : 'warn'}"></span>${p.online ? 'Home probe reporting' : 'Home probe offline'}</div><b>${p.host || 'Home PC'}${p.os ? ` · ${p.os.split(' ')[0]}` : ''}</b><div class="row muted">Last report ${fmtAgo(p.receivedAt, v.now)}${p.online ? ` · every ${p.intervalSec} s` : ''}</div>`;
}
