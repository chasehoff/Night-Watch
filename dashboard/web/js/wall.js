// The wall view (#wall): one screen for a tablet left on the wall, sized for a 9.7" iPad in landscape (1024 × 748).
// Nothing scrolls. The numbers come from the live stream every second; the status cards come from /api/state.
// It dims itself at night unless something needs you, and a tap shows a few large buttons for five seconds.
// Older iPads run Safari 13: keep to grid gaps (flex gap is ignored there) and the syntax the compat test allows.
import { $, h, ic, setHtml, toast } from './util.js';
import { live, kpiModel, spark, SRC, C, hms, cd, clamp, ago } from './live.js';

// ---------------- this device's settings (kept in the browser, not on the server) ----------------
const PREFS = { start: ['nw.wall.start', false], night: ['nw.wall.night', true] };
export const device = {
  get(k) {
    const [key, dflt] = PREFS[k];
    try {
      const v = localStorage.getItem(key);
      return v == null ? dflt : v === '1';
    } catch {
      return dflt;
    }
  },
  set(k, on) {
    try {
      localStorage.setItem(PREFS[k][0], on ? '1' : '0');
    } catch {
      /* private mode: the setting lasts until the page closes */
    }
  },
};

export const NIGHT = { from: 23, to: 6 };
const MENU_MS = 5000;
const IDLE_BACK_MS = 5 * 60000;
const ROWS = 24;
const SHORT = { collector: 'Collector', probe: 'Probe check-in', sites: 'Site checks', sweep: 'Network sweep', scan: 'Port scan', digest: 'Daily digest' };
const SRC_CLASS = { security: 'sec', dedi: 'dedi', home: 'home', sites: 'sites', push: 'push', you: 'push' };
const TONE_BADGE = { good: 'b-good', warn: 'b-warn', serious: 'b-serious', crit: 'b-crit', mute: 'b-mute' };
const pad = (n) => String(n).padStart(2, '0');

/** True during the night hours, by this device's clock. */
export function isNight(d, from = NIGHT.from, to = NIGHT.to) {
  const hr = d.getHours();
  return from > to ? hr >= from || hr < to : hr >= from && hr < to;
}
/** The next time the clock reads hour:00. */
export function nextHour(now, hour) {
  const d = new Date(now);
  d.setHours(hour, 0, 0, 0);
  if (d.getTime() <= now) d.setDate(d.getDate() + 1);
  return d.getTime();
}
/** Findings that should wake the screen and turn the status red; confirm-only items never do. */
export function wallStatus(findings) {
  const open = (findings ?? []).filter((f) => f.sev !== 'confirm');
  const urgent = open.filter((f) => f.sev === 'crit' || f.sev === 'serious');
  const tone = urgent.some((f) => f.sev === 'crit') ? 'crit' : urgent.length ? 'serious' : open.length ? 'warn' : 'good';
  const text = urgent.length ? (urgent.length === 1 ? '1 thing needs you' : `${urgent.length} things need you`) : open.length ? `${open.length} to look at` : 'All clear';
  return { tone, text, urgent, open };
}
/**
 * Whether the screen should be dim. Night hours dim it, and so does "Dim now"; "Brighten" undoes either until 6 AM.
 * An urgent finding wakes it, unless it was already showing when you tapped "Dim now" (those are in ack),
 * so a problem that lasts for days doesn't keep the room lit every night, but a new one still does.
 */
export function shouldDim({ urgent = [], ack = [], override = null, nightOn = true, date = new Date() }) {
  if (urgent.some((f) => !ack.includes(f.key))) return false;
  if (override) return override.dim;
  return nightOn && isNight(date);
}

// ---------------- state ----------------
let view = null;
let paused = false;
let pending = 0;
let override = null; // { dim, until }: "Dim now" or "Brighten" from the tap menu, until the next 6 AM
let ack = []; // urgent finding keys that were showing when "Dim now" was tapped
let menuTimer = 0;
let fastTimer = 0;
let lastClock = '';

const mounted = () => document.getElementById('wallRoot');

function dimmed() {
  if (override && Date.now() >= override.until) {
    override = null;
    ack = [];
  }
  return shouldDim({ urgent: wallStatus(view?.findings).urgent, ack, override, nightOn: device.get('night') });
}

// ---------------- markup ----------------
function kpi(id, icon, label, unit, arrow) {
  return h`<div class="card wk" id="wk${id}"><div class="l">${ic(icon)}${label}</div><div class="v">${arrow ? h`<span class="ar">↓</span>` : ''}<span id="wv${id}">—</span>${unit ? h`<small>${unit}</small>` : ''}</div><div class="d" id="wd${id}">&nbsp;</div><svg class="sp" id="ws${id}" preserveAspectRatio="none" aria-hidden="true"></svg></div>`;
}

export const wallPage = {
  html() {
    return h`<div id="wallRoot" class="wall" role="main" aria-label="Night Watch wall view">
      <div class="whead">
        <div class="wbrand"><span class="tile"><svg><use href="#nw-mark"/></svg></span><div><b>Night Watch</b><small>Home · Dedi · Sites</small></div></div>
        <span class="sbig mute" id="wPill">${ic('hourglass')}Loading</span>
        <div><span class="wlive" id="wLive"></span><span class="nightnote">${ic('moon')}<span id="wNight"></span></span></div>
        <div class="clock"><b id="wTime"></b><span id="wDate"></span></div>
      </div>
      <div class="wkpis">
        ${kpi('Cpu', 'cpu', 'CPU', '%')}
        ${kpi('Mem', 'memory-stick', 'Memory', '%')}
        ${kpi('Net', 'arrow-down-up', 'Network', 'Mb/s', true)}
        ${kpi('Ping', 'wifi', 'Home ping', 'ms')}
        ${kpi('Ssh', 'shield-alert', 'Failed SSH', '')}
      </div>
      <div class="wmain">
        <div class="card wstream"><div class="wh">${ic('activity')}Happening now<span class="wr" id="wRate"></span></div><div class="wrows" id="wRows"></div></div>
        <div class="wright">
          <div id="wAlert"></div>
          <div class="card wtrio" id="wTrio"></div>
          <div class="card wssh" id="wSsh"></div>
        </div>
        <div class="card wchart"><div class="wh">${ic('cpu')}Dedi, last 10 minutes<span class="lg"><i style="background:${C.blue}"></i><span id="wcCpu">CPU</span></span><span class="lg"><i style="background:${C.violet}"></i><span id="wcMem">Memory</span></span><span class="wr">shaded: collector runs</span></div><svg id="wChart" role="img" aria-label="Dedi CPU and memory over the last 10 minutes"></svg></div>
        <div class="card wjob"><div class="wjcols"><div><div class="wh">${ic('hourglass')}Running now</div><div id="wNow"></div></div><div><div class="wh">${ic('clock-alert')}Up next</div><div id="wNext"></div></div></div></div>
      </div>
      <div class="nightdim"></div>
      <div class="tapmenu" id="wMenu" role="menu" aria-label="Wall view">
        <button type="button" data-w="full" role="menuitem">${ic('layout-dashboard')}Full dashboard</button>
        <button type="button" data-w="dim" role="menuitem" id="wDim"></button>
        <button type="button" data-w="pause" role="menuitem" id="wPause"></button>
        <button type="button" data-w="exit" class="x" role="menuitem">${ic('x')}Exit wall view</button>
        <small>Hides after 5 seconds</small>
      </div>
    </div>`;
  },

  draw(v) {
    view = v;
    const root = mounted();
    if (!root) return;
    if (!root.dataset.wired) wire(root);
    renderAll();
  },

  /** New /api/state data: only the status parts change. */
  update(v) {
    view = v;
    if (!mounted()) return;
    renderStatus();
    renderNight();
  },
};

// ---------------- wiring ----------------
function wire(root) {
  root.dataset.wired = '1';
  root.addEventListener('click', (e) => {
    const b = e.target.closest('[data-w]');
    if (b) return menuAction(b.dataset.w);
    if (e.target.closest('.tapmenu')) return undefined;
    return root.classList.contains('menu') ? closeMenu() : openMenu();
  });
  clearInterval(fastTimer);
  fastTimer = setInterval(() => {
    if (!mounted()) return clearInterval(fastTimer);
    if (document.hidden) return undefined;
    renderClock();
    renderJobs();
    renderBans();
    renderNight();
    return undefined;
  }, 500);
}

live.listen((type, d) => {
  if (!mounted()) return;
  if (type === 'hello') renderAll();
  else if (type === 'tick') renderSecond();
  else if (type === 'ev') addRow(d);
  else if (type === 'conn') renderLive();
});

function openMenu() {
  const root = mounted();
  renderMenu();
  root.classList.add('menu');
  clearTimeout(menuTimer);
  menuTimer = setTimeout(closeMenu, MENU_MS);
}
function closeMenu() {
  clearTimeout(menuTimer);
  mounted()?.classList.remove('menu');
}
function menuAction(what) {
  closeMenu();
  if (what === 'full') location.hash = '#overview';
  else if (what === 'exit') {
    const was = device.get('start');
    device.set('start', false);
    location.hash = '#overview';
    if (was) toast('This device no longer opens in wall view. Turn it back on in Settings.');
  } else if (what === 'pause') {
    paused = !paused;
    if (!paused) {
      pending = 0;
      renderStream();
    }
    renderLive();
  } else if (what === 'dim') {
    const dim = !dimmed();
    if (dim) ack = wallStatus(view?.findings).urgent.map((f) => f.key);
    override = { dim, until: nextHour(Date.now(), NIGHT.to) };
    renderNight();
  }
}

// ---------------- rendering ----------------
function renderAll() {
  renderClock();
  renderStatus();
  renderStream();
  renderSecond();
  renderJobs();
  renderNight();
  renderLive();
}
function renderSecond() {
  renderKpis();
  renderChart();
  renderSsh();
  renderRate();
}

function renderClock() {
  const d = new Date();
  const key = `${d.getHours()}:${d.getMinutes()}`;
  if (key === lastClock) return;
  lastClock = key;
  setHtml($('#wTime'), h`${d.getHours() % 12 || 12}:${pad(d.getMinutes())}<small>${d.getHours() < 12 ? 'AM' : 'PM'}</small>`);
  $('#wDate').textContent = d.toLocaleDateString('en-US', { weekday: 'long', month: 'long', day: 'numeric' });
}

function renderLive() {
  const el = $('#wLive');
  if (!el) return;
  const on = live.connected;
  const dot = !on ? 'warn' : paused ? 'idle' : 'live';
  const text = !on ? 'Reconnecting to the server' : paused ? `Paused${pending ? ` · ${pending} new` : ''} · tap to resume` : 'Live · updated every second';
  setHtml(el, h`<span class="dot ${dot}"></span>${text}`);
  const p = $('#wPause');
  if (p) setHtml(p, paused ? h`${ic('play')}Resume` : h`${ic('pause')}Pause`);
}

function renderNight() {
  const root = mounted();
  if (!root) return;
  const dim = dimmed();
  root.classList.toggle('night', dim);
  if (dim) {
    const until = override?.dim ? override.until : nextHour(Date.now(), NIGHT.to);
    $('#wNight').textContent = `Dimmed until ${new Date(until).toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' })} · alerts wake it`;
  }
  if (root.classList.contains('menu')) renderMenu();
}
function renderMenu() {
  const dim = dimmed();
  setHtml($('#wDim'), dim ? h`${ic('sun')}Brighten` : h`${ic('moon')}Dim now`);
  renderLive();
}

function renderStatus() {
  if (!view) return;
  const st = wallStatus(view.findings);
  const pill = $('#wPill');
  pill.className = `sbig ${st.tone}`;
  setHtml(pill, h`${ic(st.tone === 'good' ? 'circle-check' : st.urgent.length ? 'siren' : 'triangle-alert')}${st.text}`);
  // The top-right card: what needs you, when something does; SSH otherwise.
  const alert = $('#wAlert');
  if (st.urgent.length) {
    const f = st.urgent[0];
    const next = st.open.find((x) => x !== f);
    const more = st.open.length - 1;
    const since = f.ago?.t ?? f.t;
    setHtml(
      alert,
      h`<div class="card walert ${f.sev}"><div class="ah">${ic(f.icon || 'siren')}${f.scope ? `${f.scope} · ` : ''}${f.badge ?? 'Alert'}${since ? h`<span>${ago(Math.max(0, Date.now() - since))}</span>` : ''}</div><b>${f.short ?? f.title}</b><p>${f.meta ?? f.detail ?? ''}</p>${next ? h`<div class="wmore">${ic('triangle-alert')}<em>${next.short ?? next.title}</em><span>${more > 1 ? `+${more - 1} more` : ''}</span></div>` : ''}</div>`,
    );
  } else setHtml(alert, '');
  $('#wSsh').classList.toggle('hidden', st.urgent.length > 0);
  renderTrio();
}

function renderTrio() {
  if (!view) return;
  const v = view;
  const o = v.orbs;
  const lastPing = live.pings.at(-1);
  const ping = lastPing?.ms != null && live.now() - lastPing.t < 15000 ? ` · ping ${Math.round(lastPing.ms)} ms` : '';
  const home = v.home.probe ? `${v.home.online} devices online${v.home.newToday ? ` · ${v.home.newToday} new today` : ping}` : o.home.sub;
  const cs = v.dedi.containers ?? [];
  const running = cs.filter((c) => c.state !== 'e').length;
  const fw = v.security.firewall;
  const dedi = cs.length ? `${running} of ${cs.length} containers running${fw && fw.active === false ? ' · firewall off' : ''}` : o.dedi.sub;
  const down = v.sites.rows.filter((r) => r.down).map((r) => r.name);
  const sites = v.sites.rows.length ? `${v.sites.up} of ${v.sites.count} up${down.length ? ` · ${down.join(', ')} down` : v.sites.slow ? ` · ${v.sites.slow} slow` : ''}` : o.sites.sub;
  const row = (icon, name, orb, sub) =>
    h`<div class="st${orb.tone === 'crit' || orb.tone === 'serious' ? ' bad' : orb.tone === 'warn' ? ' warn' : ''}"><span class="ico">${ic(icon)}</span><div><b>${name}</b><small>${sub}</small></div><span class="badge lg ${TONE_BADGE[orb.tone] ?? 'b-mute'}">${orb.label}</span></div>`;
  setHtml($('#wTrio'), h`<div class="wh">${ic('layout-dashboard')}Status</div>${row('house-wifi', 'Home network', o.home, home)}${row('server', 'Dedi', o.dedi, dedi)}${row('globe', 'Client sites', o.sites, sites)}`);
}

function setV(id, txt) {
  const el = $(id);
  if (el.textContent !== txt) el.textContent = txt;
}
function renderKpis() {
  const k = kpiModel();
  setV('#wvCpu', k.cpu.v);
  $('#wdCpu').textContent = k.cpu.d;
  $('#wkCpu').classList.toggle('hot', k.cpu.n > 80);
  spark($('#wsCpu'), k.cpu.vals, C.blue, { max: 100 });
  setV('#wvMem', k.mem.v);
  $('#wdMem').textContent = k.mem.d;
  $('#wkMem').classList.toggle('hot', k.mem.n > 90);
  spark($('#wsMem'), k.mem.vals, C.violet, { min: 0, max: 100 });
  setV('#wvNet', k.net.v);
  $('#wdNet').textContent = k.net.d;
  spark($('#wsNet'), k.net.vals, C.green, { second: k.net.second });
  setV('#wvPing', k.ping.v);
  $('#wdPing').textContent = k.ping.d;
  $('#wkPing').classList.toggle('hot', k.ping.v === 'lost' || k.ping.n > 150);
  spark($('#wsPing'), k.ping.vals, '#86b6ef', { min: 0 });
  setV('#wvSsh', k.ssh.v);
  $('#wdSsh').textContent = k.ssh.d;
  spark($('#wsSsh'), k.ssh.vals, C.violet, { bars: true, max: k.ssh.max });
}

function renderRate() {
  const now = live.now();
  const n = live.events.filter((e) => e.t > now - 60000).length;
  $('#wRate').textContent = `${n} event${n === 1 ? '' : 's'} a minute`;
}

function rowHtml(e, fresh) {
  const [, icon] = SRC[e.src] ?? SRC.dedi;
  const bad = e.badge?.[0] === 'crit';
  return h`<div class="wev${e.quiet ? ' quiet' : ''}${bad ? ' crit' : ''}${fresh ? ' new' : ''}"><time>${hms(e.t)}</time><span class="wsi ${bad ? 'bad' : (SRC_CLASS[e.src] ?? 'dedi')}">${ic(icon)}</span><div class="wtx"><b>${e.text}</b>${e.meta ? h`<em>${e.meta}</em>` : ''}</div>${e.badge ? h`<span class="badge b-${e.badge[0]}">${e.badge[1]}</span>` : h`<span></span>`}</div>`;
}
function renderStream() {
  const el = $('#wRows');
  const list = live.events.slice(-ROWS).reverse();
  setHtml(el, list.length ? h`${list.map((e) => rowHtml(e, false))}` : h`<div class="wnone">${live.connected ? 'Nothing yet. Events show up here as they happen.' : 'Connecting to the server…'}</div>`);
}
function addRow(e) {
  if (paused) {
    pending++;
    renderLive();
    return;
  }
  const el = $('#wRows');
  el.querySelector('.wnone')?.remove();
  const t = document.createElement('template');
  t.innerHTML = String(rowHtml(e, true)).trim();
  el.insertBefore(t.content.firstElementChild, el.firstChild);
  while (el.children.length > ROWS) el.lastElementChild.remove();
}

function renderChart() {
  const svg = $('#wChart');
  const W = svg.clientWidth;
  const H = svg.clientHeight;
  if (!W || !H) return;
  const T = 4;
  const B = 15;
  const now = live.now();
  const t1 = live.samples.at(-1)?.t ?? now;
  const t0 = t1 - 600000;
  const data = live.samples.filter((d) => d.t >= t0);
  const x = (t) => ((t - t0) / (t1 - t0)) * W;
  const y = (v) => T + (1 - clamp(v, 0, 100) / 100) * (H - T - B);
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  let out = '';
  for (const v of [0, 50, 100]) out += `<line x1="0" x2="${W}" y1="${y(v)}" y2="${y(v)}" stroke="rgba(150,165,255,${v ? 0.07 : 0.14})"/>`;
  const bands = [...live.runs, ...live.jobs.filter((j) => j.kind === 'collector').map((j) => ({ start: j.start, end: now }))];
  for (const r of bands) {
    if (r.end < t0 || r.start > t1) continue;
    const a = x(Math.max(r.start, t0));
    const b = x(Math.min(r.end, t1));
    out += `<rect x="${a.toFixed(1)}" y="${T}" width="${Math.max(2, b - a).toFixed(1)}" height="${H - T - B}" fill="rgba(144,133,233,.12)" rx="2"/>`;
  }
  const path = (k) => {
    let d = '';
    let pen = false;
    let prevT = 0;
    for (const p of data) {
      if (p[k] == null || p.t - prevT > 3000) pen = false;
      prevT = p.t;
      if (p[k] == null) continue;
      d += `${pen ? 'L' : 'M'}${x(p.t).toFixed(1)},${y(p[k]).toFixed(1)}`;
      pen = true;
    }
    return d;
  };
  out += `<path d="${path('mem')}" fill="none" stroke="${C.violet}" stroke-width="2" stroke-linejoin="round"/><path d="${path('cpu')}" fill="none" stroke="${C.blue}" stroke-width="2" stroke-linejoin="round"/>`;
  out += `<text class="xl" x="2" y="${H - 2}">−10 min</text><text class="xl" x="${W / 2}" y="${H - 2}" text-anchor="middle">−5 min</text><text class="xl" x="${W - 2}" y="${H - 2}" text-anchor="end">now</text>`;
  if (!data.length) out += `<text class="xl" x="${W / 2}" y="${(H - B) / 2 + 4}" text-anchor="middle">${live.connected ? 'Waiting for the first samples…' : 'Not connected'}</text>`;
  svg.innerHTML = out;
  const s = live.samples.at(-1);
  $('#wcCpu').textContent = s?.cpu != null ? `CPU ${s.cpu.toFixed(1)}%` : 'CPU';
  $('#wcMem').textContent = s?.mem != null ? `Memory ${s.mem.toFixed(1)}%` : 'Memory';
}

const RING = 100.5;
function renderJobs() {
  const now = live.now();
  const j = live.jobs[0];
  let body;
  if (j) {
    const elapsed = Math.max(0, now - j.start);
    const p = j.p != null ? j.p : j.est ? Math.min(0.95, elapsed / j.est) : null;
    const steps = j.steps ?? [];
    const cur = steps.findIndex((s) => s.state === 'run');
    const k = cur >= 0 ? cur : steps.filter((s) => s.state === 'done').length;
    const done = steps.filter((s) => s.state === 'done');
    const more = live.jobs.length - 1;
    body = h`<div class="now"><b>${j.title}</b><span>${(elapsed / 1000).toFixed(1)} s</span></div><div class="prog${p == null ? ' ind' : ''}"><i style="width:${p == null ? 30 : (clamp(p, 0, 1) * 100).toFixed(1)}%"></i></div>${
      steps.length
        ? h`<div class="wsteps"><i class="cur">Step ${Math.min(k + 1, steps.length)} of ${steps.length}${steps[k] ? ` · ${steps[k].label}` : ''}</i></div><div class="wsteps">${done.map((s) => h`<i class="ok">✓ ${s.label}</i>`)}</div>`
        : j.sub
          ? h`<div class="wsteps">${j.sub}</div>`
          : ''
    }${more > 0 ? h`<div class="wsteps">+${more} more running</div>` : ''}`;
  } else {
    const n = live.sched.filter((s) => s.next && s.every < 86400000).sort((a, b) => a.next - b.next)[0];
    const lastRun = [...live.events].reverse().find((e) => e.det?.kind === 'run');
    const frac = n ? clamp(1 - (n.next - now) / n.every, 0, 1) : 0;
    const took = lastRun?.meta ? `last run took ${lastRun.meta.split(' · ')[0]}` : n ? `${SHORT[n.k] ?? n.name} next` : '';
    body = h`<div class="widle"><svg viewBox="0 0 40 40" aria-hidden="true"><circle cx="20" cy="20" r="16" fill="none" stroke="rgba(255,255,255,.08)" stroke-width="3"/><circle cx="20" cy="20" r="16" fill="none" stroke="#4f7cf0" stroke-width="3" stroke-linecap="round" stroke-dasharray="${(frac * RING).toFixed(1)} ${RING}" transform="rotate(-90 20 20)"/></svg><div><b>${live.connected ? 'Nothing running' : 'Not connected'}</b><small>${took}</small></div></div>`;
  }
  setHtml($('#wNow'), body);
  const next = live.sched
    .filter((s) => s.running || s.next != null)
    .sort((a, b) => (a.running ? 0 : a.next) - (b.running ? 0 : b.next))
    .slice(0, 4);
  setHtml(
    $('#wNext'),
    next.length
      ? h`${next.map((s) => {
          const left = s.next - now;
          return h`<div class="nx${s.late ? ' late' : ''}"><em>${SHORT[s.k] ?? s.name}</em><span>${s.running ? 'running' : left <= 0 ? 'now' : cd(left)}</span></div>`;
        })}`
      : h`<div class="nx"><em>${live.connected ? 'Nothing scheduled' : 'Waiting for the server'}</em><span></span></div>`,
  );
}

function renderSsh() {
  const s = live.ssh;
  const el = $('#wSsh');
  if (!s) {
    setHtml(el, h`<div class="wh">${ic('shield-half')}SSH</div><div class="wnone sm">Waiting for the server…</div>`);
    return;
  }
  const users = s.users.slice(0, 6);
  const tried = users.length ? h`<div class="us">${users.map(([u, n]) => h`<i>${u}<b>${n}</b></i>`)}</div>` : h`<div class="us"><i class="none">No usernames tried in 10 min</i></div>`;
  if (!s.f2b.active) {
    setHtml(
      el,
      h`<div class="wh">${ic('shield-half')}SSH<span class="badge b-warn">${s.f2b.installed ? 'fail2ban stopped' : 'fail2ban off'}</span></div><div class="wstat"><div><b>${s.min}</b>failed last minute</div><div><b>${s.ten}</b>in 10 min</div><div><b>${s.lastLogin ? ago(live.now() - s.lastLogin.t) : '—'}</b>since a login</div></div>${tried}`,
    );
    return;
  }
  setHtml(el, h`<div class="wh">${ic('shield-half')}SSH bans<span class="badge ${s.bans.length ? 'b-serious' : 'b-good'}">${s.bans.length ? `${s.bans.length} banned now` : 'none banned'}</span></div><div id="wBans"></div>${tried}`);
  renderBans();
}
function renderBans() {
  const s = live.ssh;
  const el = document.getElementById('wBans');
  if (!s || !el) return;
  setHtml(
    el,
    s.bans.length
      ? h`${s.bans.slice(0, 3).map((b) => h`<div class="bn"><code>${b.ip}</code><small>${b.user ? `tried ${b.user}` : `banned ${hms(b.at)}`}</small><span>${b.until ? cd(b.until - live.now()) : 'permanent'}</span></div>`)}`
      : h`<div class="bn"><small>${s.min ? `${s.min} failed logins in the last minute` : 'Quiet: nobody is guessing right now'}</small></div>`,
  );
}

// ---------------- kiosk: go back to the wall after a while ----------------
let lastTouch = Date.now();
/** On a device set to open in wall view, return to it after 5 minutes without a touch. */
export function watchIdle(state) {
  const touched = () => {
    lastTouch = Date.now();
  };
  for (const ev of ['touchstart', 'mousedown', 'keydown', 'wheel']) document.addEventListener(ev, touched, { passive: true, capture: true });
  setInterval(() => {
    if (!state().signedIn || state().page === 'wall' || !device.get('start')) return;
    if (Date.now() - lastTouch >= IDLE_BACK_MS) location.hash = '#wall';
  }, 15000);
}
