// The Live page and the stream behind it. /api/live (Server-Sent Events) sends everything once on connect, then a
// tick every second (host sample, home pings, jobs, schedule, SSH), each new event, and "state" when the page should
// fetch /api/state again. The stream runs on every page: it also drives toasts and refreshes.
import { $, h, ic, setHtml } from './util.js';

export const SRC = { dedi: ['Dedi', 'server'], home: ['Home', 'house-wifi'], sites: ['Sites', 'globe'], security: ['Security', 'shield-half'], push: ['Push', 'send'], you: ['You', 'user'] };
const MAX_EVENTS = 600;
const SHOWN = 250;
const HIDDEN_CLOSE_MS = 5 * 60000;
export const C = { blue: '#3987e5', violet: '#9085e9', green: '#199e70', amber: '#fab219' };

const pad = (n) => String(n).padStart(2, '0');
export const hms = (t) => {
  const d = new Date(t);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
};
export const cd = (ms) => {
  const s = Math.max(0, Math.ceil(ms / 1000));
  return s >= 3600 ? `${Math.floor(s / 3600)} h ${pad(Math.floor((s % 3600) / 60))} m` : `${Math.floor(s / 60)}:${pad(s % 60)}`;
};
export const ago = (ms) => (ms < 90000 ? `${Math.round(ms / 1000)} s` : ms < 5400000 ? `${Math.round(ms / 60000)} min` : ms < 172800000 ? `${Math.round(ms / 3600000)} h` : `${Math.round(ms / 86400000)} d`);
export const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
const fmtDur = (ms) => (ms == null ? '' : ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(1)} s`);
export const num = (v, d = 1) => (v == null || !Number.isFinite(v) ? '—' : v.toFixed(d));
export const banLen = (s) => (s == null ? '' : s < 0 ? 'permanent ban' : s >= 3600 ? `${Math.round(s / 3600)} h ban` : `${Math.round(s / 60)} min ban`);

// ---------------- the stream ----------------
export const live = {
  connected: false,
  wanted: false,
  skew: 0,
  lastStateAt: 0,
  samples: [],
  pings: [],
  events: [],
  jobs: [],
  sched: [],
  ssh: null,
  runs: [],
  probe: null,
  onState: null,
  onToast: null,
  onSignedOut: null,
  listeners: [],
  es: null,
  retryTimer: 0,
  retries: 0,
  hiddenTimer: 0,

  /** Server time now, from the last tick. */
  now() {
    return Date.now() + this.skew;
  },
  /** Follow the stream from another view: fn(type, data) gets 'hello', 'tick', 'ev' and 'conn'. */
  listen(fn) {
    this.listeners.push(fn);
  },
  emit(type, d) {
    for (const fn of this.listeners) fn(type, d);
  },
  /** True when the stream is up and delivered a refresh recently, so the slow poll can rest. */
  fresh() {
    return this.connected && Date.now() - this.lastStateAt < 90000;
  },

  connect() {
    this.wanted = true;
    if (this.es) return;
    clearTimeout(this.retryTimer);
    const es = new EventSource('/api/live');
    this.es = es;
    es.addEventListener('hello', (m) => this.hello(JSON.parse(m.data)));
    es.addEventListener('tick', (m) => this.tick(JSON.parse(m.data)));
    es.addEventListener('ev', (m) => this.ev(JSON.parse(m.data)));
    es.addEventListener('state', () => {
      this.lastStateAt = Date.now();
      this.onState?.();
    });
    es.addEventListener('bye', () => {
      this.disconnect();
      this.onSignedOut?.();
    });
    es.onerror = () => {
      this.setConnected(false);
      if (es.readyState === EventSource.CLOSED) {
        // Refused (signed out, too many tabs) or the server went away: try again, slower each time.
        this.es = null;
        if (this.wanted) this.retryTimer = setTimeout(() => this.connect(), Math.min(60000, 3000 * 2 ** this.retries++));
      }
    };
  },
  disconnect() {
    this.wanted = false;
    clearTimeout(this.retryTimer);
    this.es?.close();
    this.es = null;
    this.setConnected(false);
  },
  setConnected(on) {
    if (this.connected === on) return;
    this.connected = on;
    const pill = document.getElementById('livePill');
    if (pill) {
      pill.classList.toggle('off', !on);
      setHtml(pill, h`<span class="dot ${on ? 'live' : 'idle'}"></span>${on ? 'LIVE' : 'OFF'}`);
    }
    if (mounted()) renderHead();
    this.emit('conn', on);
  },

  hello(d) {
    this.retries = 0;
    this.skew = d.t - Date.now();
    this.samples = d.samples ?? [];
    this.pings = d.pings ?? [];
    this.events = (d.events ?? []).slice(-MAX_EVENTS);
    this.apply(d);
    this.lastStateAt = Date.now();
    this.setConnected(true);
    if (mounted()) {
      pending = 0;
      renderAll();
    }
    this.emit('hello', d);
  },
  tick(d) {
    this.skew = d.t - Date.now();
    if (d.s && d.s.t > (this.samples.at(-1)?.t ?? 0)) this.samples.push(d.s);
    while (this.samples.length && this.samples[0].t < d.t - 600000) this.samples.shift();
    for (const p of d.p ?? []) if (p.t > (this.pings.at(-1)?.t ?? 0)) this.pings.push(p);
    while (this.pings.length && this.pings[0].t < d.t - 600000) this.pings.shift();
    this.apply(d);
    if (mounted()) renderSecond();
    this.emit('tick', d);
  },
  apply(d) {
    this.jobs = d.jobs ?? [];
    this.sched = d.sched ?? [];
    this.ssh = d.ssh ?? null;
    this.runs = d.runs ?? [];
    this.probe = d.probe ?? null;
  },
  ev(e) {
    this.events.push(e);
    if (this.events.length > MAX_EVENTS) this.events.shift();
    if (e.toast) this.onToast?.(e);
    if (mounted()) addRow(e);
    this.emit('ev', e);
  },
};

document.addEventListener('visibilitychange', () => {
  // A tab left in the background lets go of the stream after a while; it comes back when you look again.
  clearTimeout(live.hiddenTimer);
  if (document.hidden) {
    live.hiddenTimer = setTimeout(() => {
      if (!live.wanted) return;
      live.es?.close();
      live.es = null;
      live.setConnected(false);
    }, HIDDEN_CLOSE_MS);
  } else if (live.wanted && !live.es) live.connect();
});

// ---------------- toasts for events, on every page ----------------
const TONE_INK = { crit: 'var(--crit-ink)', serious: 'var(--serious-ink)', warn: 'var(--warn-ink)', good: 'var(--good-ink)', info: 'var(--blue-ink)' };
const recentToasts = new Map();
export function eventToast(e) {
  const now = Date.now();
  if (now - (recentToasts.get(e.text) ?? 0) < 60000) return;
  recentToasts.set(e.text, now);
  const root = $('#toasts');
  while (root.querySelectorAll('.toast.evt').length >= 3) root.querySelector('.toast.evt').remove();
  const el = document.createElement('div');
  el.className = 'toast evt';
  el.setAttribute('role', 'status');
  const tone = e.badge?.[0] ?? 'info';
  setHtml(el, h`<span class="ti" style="color:${TONE_INK[tone] ?? TONE_INK.info}">${ic(SRC[e.src]?.[1] ?? 'activity')}</span><div><b>${e.text}</b>${e.meta ? h`<br><span class="muted">${e.meta}</span>` : ''}</div>`);
  el.addEventListener('click', () => {
    location.hash = '#live';
    el.remove();
  });
  root.appendChild(el);
  setTimeout(() => {
    el.style.transition = 'opacity .3s';
    el.style.opacity = '0';
    setTimeout(() => el.remove(), 320);
  }, 7000);
}

// ---------------- page state ----------------
let filter = 'all';
let onlyChg = false;
let paused = false;
let pending = 0;
let belowNew = 0;
let rangeSec = 180;
let hoverX = null;
let fastTimer = 0;

const mounted = () => document.getElementById('liveRoot');
const visible = (e) => (filter === 'all' || e.src === filter) && (!onlyChg || e.chg);

// ---------------- markup ----------------
function kpiCard(id, icon, label, unit, arrow = false) {
  return h`<div class="card kpi"><div class="l">${ic(icon)}${label}</div><div class="v" id="k${id}">${arrow ? h`<span class="arrow">↓</span>` : ''}<span class="tick">—</span>${unit ? h`<small>${unit}</small>` : ''}</div><div class="d" id="k${id}D">&nbsp;</div><svg class="spark" id="s${id}" preserveAspectRatio="none"></svg></div>`;
}

export const livePage = {
  html() {
    const seg = (key, label) => h`<button type="button" data-f="${key}" class="${filter === key ? 'on' : ''}" aria-pressed="${filter === key}">${label}</button>`;
    const rng = (s, label) => h`<button type="button" data-r="${s}" class="${rangeSec === s ? 'on' : ''}" aria-pressed="${rangeSec === s}">${label}</button>`;
    return h`<div id="liveRoot">
      <div class="top">
        <div><h1>Live</h1><div class="sub">Everything Night Watch is doing, second by second.</div></div>
        <div class="tools">
          <div class="chip" id="streamChip"><span class="dot idle" id="streamDot"></span><span id="streamTxt">Connecting</span><span class="muted num" id="lag"></span></div>
          <button class="btn" id="pauseBtn" type="button"></button>
          <a class="btn" href="#wall">${ic('tablet')}Wall view</a>
        </div>
      </div>
      <div class="kpis5">
        ${kpiCard('Cpu', 'cpu', 'CPU', '%')}
        ${kpiCard('Mem', 'memory-stick', 'Memory', '%')}
        ${kpiCard('Net', 'arrow-down-up', 'Network', 'Mb/s', true)}
        ${kpiCard('Ping', 'wifi', 'Home ping', 'ms')}
        ${kpiCard('Ssh', 'shield-alert', 'Failed SSH', '')}
      </div>
      <div class="grid" style="margin-top:16px">
        <div class="card s8">
          <div class="ch">
            <div class="ct">${ic('logs')}Stream <span class="rate" id="rate"></span></div>
            <div class="tools">
              <div class="seg" id="filters" role="group" aria-label="Show">${seg('all', 'All')}${seg('dedi', 'Dedi')}${seg('home', 'Home')}${seg('sites', 'Sites')}${seg('security', 'Security')}${seg('push', 'Pushes')}</div>
              <label class="mini"><span class="switch"><input type="checkbox" id="onlyChg" ${onlyChg ? 'checked' : ''}><i></i></span>Changes only</label>
            </div>
          </div>
          <div class="streamwrap"><button type="button" class="newpill hidden" id="newPill"></button><div class="stream" id="stream" aria-live="off"></div></div>
        </div>
        <div class="s4 col">
          <div class="card">
            <div class="ch"><div class="ct">${ic('refresh-cw')}Running now</div><span class="muted num" id="jobCount" style="font-size:12px"></span></div>
            <div id="jobs"></div>
          </div>
          <div class="card">
            <div class="ch"><div class="ct">${ic('hourglass')}Up next</div></div>
            <div id="sched"></div>
          </div>
        </div>
        <div class="card s8">
          <div class="ch">
            <div class="ct">${ic('activity')}Dedi, every second</div>
            <div class="tools">
              <div class="legend"><span><i style="background:${C.blue}"></i>CPU</span><span><i style="background:${C.violet}"></i>Memory</span><span><i class="band"></i>Collector run</span></div>
              <div class="seg" id="range" role="group" aria-label="Time range">${rng(60, '1m')}${rng(180, '3m')}${rng(600, '10m')}</div>
            </div>
          </div>
          <div class="chart live" id="lchart"><svg id="lchartSvg" role="img" aria-label="CPU and memory over the last minutes"></svg><div class="tip" id="ltip"></div></div>
        </div>
        <div class="card s4">
          <div class="ch"><div class="ct">${ic('shield-x')}SSH right now</div><span class="muted" style="font-size:12px" id="f2bLabel"></span></div>
          <div class="statrow"><div><b class="num" id="sshMin">—</b>last minute</div><div><b class="num" id="sshBanned">—</b>banned now</div><div><b class="num" id="sshLast">—</b>since last login</div></div>
          <div id="bans"></div>
          <div class="sect-h" style="margin:14px 0 0">Usernames tried in the last 10 min</div>
          <div class="tried" id="tried"></div>
        </div>
      </div>
    </div>`;
  },

  draw() {
    const root = mounted();
    if (!root) return;
    if (!root.dataset.wired) wire(root);
    renderAll();
  },
};

function wire(root) {
  root.dataset.wired = '1';
  const stream = $('#stream', root);
  stream.addEventListener('click', (ev) => {
    const row = ev.target.closest('.ev.exp');
    if (!row || ev.target.closest('.det')) return;
    row.classList.toggle('open');
    row.setAttribute('aria-expanded', String(row.classList.contains('open')));
  });
  stream.addEventListener('keydown', (ev) => {
    if ((ev.key === 'Enter' || ev.key === ' ') && ev.target.matches('.ev.exp')) {
      ev.preventDefault();
      ev.target.click();
    }
  });
  stream.addEventListener('scroll', () => {
    if (stream.scrollTop < 4 && belowNew) {
      belowNew = 0;
      $('#newPill').classList.add('hidden');
    }
  });
  $('#newPill', root).addEventListener('click', () => stream.scrollTo({ top: 0, behavior: 'smooth' }));
  $('#pauseBtn', root).addEventListener('click', () => {
    paused = !paused;
    if (!paused) {
      pending = 0;
      renderStream();
    }
    renderHead();
  });
  $('#filters', root).addEventListener('click', (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    filter = b.dataset.f;
    for (const x of $('#filters').children) {
      x.classList.toggle('on', x === b);
      x.setAttribute('aria-pressed', String(x === b));
    }
    renderStream();
  });
  $('#range', root).addEventListener('click', (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    rangeSec = Number(b.dataset.r);
    for (const x of $('#range').children) {
      x.classList.toggle('on', x === b);
      x.setAttribute('aria-pressed', String(x === b));
    }
    renderChart();
  });
  $('#onlyChg', root).addEventListener('change', (e) => {
    onlyChg = e.target.checked;
    renderStream();
  });
  const chart = $('#lchart', root);
  chart.addEventListener('mousemove', (e) => {
    hoverX = e.clientX - chart.getBoundingClientRect().left;
    renderChart();
  });
  chart.addEventListener('mouseleave', () => {
    hoverX = null;
    renderChart();
  });
  clearInterval(fastTimer);
  fastTimer = setInterval(() => {
    if (!mounted()) return clearInterval(fastTimer);
    if (document.hidden) return;
    renderJobs();
    renderSched();
    renderBans();
  }, 250);
}

// ---------------- rendering ----------------
function renderAll() {
  renderHead();
  renderStream();
  renderSecond();
  renderJobs();
  renderSched();
}

function renderSecond() {
  renderKpis();
  renderSsh();
  renderChart();
  renderRate();
}

function renderHead() {
  const on = live.connected;
  $('#streamDot').className = `dot ${on && !paused ? 'live' : on ? 'idle' : 'warn'}`;
  $('#streamTxt').textContent = !on ? (live.wanted ? 'Reconnecting' : 'Not connected') : paused ? 'Stream paused' : 'Streaming';
  setHtml($('#pauseBtn'), paused ? h`${ic('play')}Resume${pending ? ` · ${pending} new` : ''}` : h`${ic('pause')}Pause stream`);
}

function renderRate() {
  const now = live.now();
  const n = live.events.filter((e) => e.t > now - 60000).length;
  $('#rate').textContent = `· ${n} event${n === 1 ? '' : 's'} a minute`;
  const last = live.samples.at(-1);
  $('#lag').textContent = live.connected && last ? `${Math.max(0, Math.round(Date.now() + live.skew - last.t))} ms` : '';
}

function dlRow(label, text) {
  return text ? h`<dt>${label}</dt><dd>${text}</dd>` : '';
}

const STEP_COLORS = [C.blue, C.green, C.violet, '#86b6ef', '#c3bcf5', '#7fd1b2'];
function detHtml(d) {
  if (d.kind === 'run') {
    const s = d.sum ?? {};
    const sys = s.sys;
    const dk = s.docker;
    const sec = s.security ?? {};
    const onOff = (v) => (v == null ? '?' : v ? 'on' : 'off');
    const total = (d.steps ?? []).reduce((a, x) => a + (x.ms ?? 0), 0) || 1;
    return h`<dl>
      ${dlRow('System', sys && `CPU ${num(sys.cpu)}% · memory ${num(sys.mem)}% · disk ${num(sys.disk, 0)}% · load ${num(sys.load, 2)}`)}
      ${dlRow('Docker', dk && `${dk.n} containers · ${dk.running} running${dk.badN ? ` · ${dk.badN} need a look (${dk.bad.join(', ')})` : ''}`)}
      ${dlRow('Security', `${sec.listening ?? '?'} listening sockets · ${sec.accounts ?? '?'} login accounts, ${sec.keys ?? '?'} SSH keys · firewall ${onOff(sec.ufw)} · fail2ban ${onOff(sec.fail2ban)}${sec.sshFails != null ? ` · ${sec.sshFails} failed SSH logins since the last run` : ''}`)}
      ${dlRow('Updates', s.updates && (s.updates.total ? `${s.updates.total} pending, ${s.updates.security} of them security` : 'none pending'))}
      ${dlRow('Sites', s.sites && `${s.sites.up} of ${s.sites.n} up (from the site monitor's last check)`)}
      ${dlRow('Findings', s.findings && `${s.findings.open} open · ${s.findings.pushed ? `${s.findings.pushed} pushed` : 'no push'}`)}
      ${dlRow('Problems', s.errors?.length ? s.errors.join('; ') : '')}
    </dl>
    <div class="timing">${(d.steps ?? []).map((x, i) => h`<i style="width:${(((x.ms ?? 0) / total) * 100).toFixed(1)}%;background:${STEP_COLORS[i % STEP_COLORS.length]}"></i>`)}</div>
    <div class="tl">${(d.steps ?? []).map((x, i) => h`<span><i style="background:${STEP_COLORS[i % STEP_COLORS.length]}"></i>${x.label} <b>${fmtDur(x.ms)}</b></span>`)}</div>
    <div class="tl">Steps run side by side, so the total is shorter than the sum.</div>`;
  }
  if (d.kind === 'sites') {
    return h`<dl>${(d.rows ?? []).map((r) => h`<dt>${r.name}</dt><dd>${r.ok ? `up · ${fmtDur(r.ms)}` : h`<span style="color:var(--crit-ink)">${r.e ?? 'failed'}</span>`}</dd>`)}</dl>`;
  }
  return '';
}

function rowHtml(e) {
  const [label, icon] = SRC[e.src] ?? SRC.dedi;
  const exp = Boolean(e.det);
  return h`<div class="ev${e.chg ? ' chg' : ''}${e.quiet ? ' quiet' : ''}${exp ? ' exp' : ''}" data-id="${e.id}"${exp ? h` tabindex="0" role="button" aria-expanded="false"` : ''}>
    <time datetime="${new Date(e.t).toISOString()}">${hms(e.t)}</time><span class="src">${ic(icon)}${label}</span>
    <div class="msg"><span class="tx">${e.text}</span>${e.meta ? h`<span class="mt">${e.meta}</span>` : ''}</div>
    <div class="rt">${e.badge ? h`<span class="badge b-${e.badge[0]}">${e.badge[1]}</span>` : ''}${exp ? h`<span class="chev"></span>` : ''}</div>
    ${exp ? h`<div class="det">${detHtml(e.det)}</div>` : ''}</div>`;
}

function renderStream() {
  const el = $('#stream');
  const list = live.events.filter(visible).slice(-SHOWN).reverse();
  setHtml(
    el,
    list.length
      ? h`${list.map(rowHtml)}`
      : h`<div class="none">${live.connected ? (live.events.length ? 'Nothing matches this filter yet.' : 'Nothing here yet. It fills in as things happen.') : 'Connecting to the server…'}</div>`,
  );
  belowNew = 0;
  $('#newPill').classList.add('hidden');
}

function addRow(e) {
  if (!visible(e)) return;
  if (paused) {
    pending++;
    renderHead();
    return;
  }
  const el = $('#stream');
  el.querySelector('.none')?.remove();
  const t = document.createElement('template');
  t.innerHTML = String(rowHtml(e)).trim();
  const row = t.content.firstElementChild;
  row.classList.add('enter');
  const keep = el.scrollTop > 4;
  el.prepend(row);
  if (keep) {
    el.scrollTop += row.offsetHeight;
    belowNew++;
    const p = $('#newPill');
    p.textContent = `↑ ${belowNew} new`;
    p.classList.remove('hidden');
  }
  while (el.children.length > SHOWN) el.lastElementChild.remove();
}

/** A small sparkline. Gaps (null) break the line. */
export function spark(svg, vals, color, { max, min = 0, bars = false, second } = {}) {
  const W = svg.clientWidth || 200;
  const H = svg.clientHeight || 46;
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  const real = vals.filter((v) => v != null);
  if (!real.length) {
    svg.innerHTML = '';
    return;
  }
  const hi = max ?? Math.max(...real, ...(second ?? []).filter((v) => v != null), 1) * 1.15;
  const y = (v) => H - 2 - ((clamp(v, min, hi) - min) / (hi - min || 1)) * (H - 6);
  if (bars) {
    const bw = W / vals.length;
    svg.innerHTML = vals.map((v, i) => `<rect x="${(i * bw + 0.5).toFixed(1)}" y="${y(v ?? 0).toFixed(1)}" width="${Math.max(1, bw - 1.5).toFixed(1)}" height="${Math.max(0, H - 2 - y(v ?? 0)).toFixed(1)}" rx="1" fill="${color}" opacity="${i === vals.length - 1 ? 1 : 0.55}"/>`).join('');
    return;
  }
  const x = (i) => (vals.length > 1 ? (i / (vals.length - 1)) * W : W);
  const line = (vs) => {
    let d = '';
    let pen = false;
    vs.forEach((v, i) => {
      if (v == null) return void (pen = false);
      d += `${pen ? 'L' : 'M'}${x(i).toFixed(1)},${y(v).toFixed(1)}`;
      pen = true;
    });
    return d;
  };
  const first = vals.findIndex((v) => v != null);
  const id = `${svg.id}g`;
  const d = line(vals);
  let out = `<defs><linearGradient id="${id}" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="${color}" stop-opacity=".28"/><stop offset="1" stop-color="${color}" stop-opacity="0"/></linearGradient></defs>`;
  if (!vals.slice(first).includes(null)) out += `<path d="${d}L${W},${H}L${x(first).toFixed(1)},${H}Z" fill="url(#${id})"/>`;
  out += `<path d="${d}" fill="none" stroke="${color}" stroke-width="1.6"/>`;
  if (second) out += `<path d="${line(second)}" fill="none" stroke="${C.blue}" stroke-width="1.4" stroke-dasharray="3 2"/>`;
  const lastV = vals.at(-1);
  if (lastV != null) out += `<circle cx="${W - 1.5}" cy="${y(lastV).toFixed(1)}" r="2.6" fill="${color}"/>`;
  svg.innerHTML = out;
}

function setV(id, txt) {
  const v = $(id);
  const t = v.querySelector('.tick');
  if (t.textContent === txt) return;
  t.textContent = txt;
  v.classList.add('bump');
  setTimeout(() => v.classList.remove('bump'), 350);
}

/** One value per second for the last n seconds, null where nothing came in. */
function perSecond(list, key, n, now) {
  const out = Array.from({ length: n }, () => null);
  const end = Math.floor(now / 1000);
  for (const p of list) {
    const i = n - 1 - (end - Math.floor(p.t / 1000));
    if (i >= 0 && i < n) out[i] = p[key];
  }
  return out;
}

const rate = (v) => (v == null ? '—' : v >= 100 ? v.toFixed(0) : v.toFixed(1));
/** The five headline numbers, their detail lines and the last minute behind each sparkline. */
export function kpiModel() {
  const now = live.now();
  const s = live.samples.at(-1);
  const last = live.samples.slice(-60);
  const collecting = live.jobs.some((j) => j.kind === 'collector');
  const lastPing = live.pings.at(-1);
  const fresh = lastPing && now - lastPing.t < 15000;
  const recent = live.pings.filter((p) => p.t > now - 60000);
  const loss = recent.length ? Math.round((recent.filter((p) => p.ms == null).length / recent.length) * 100) : null;
  const ssh = live.ssh;
  return {
    cpu: { v: num(s?.cpu), n: s?.cpu, d: collecting ? 'dedi · collector running' : s?.load != null ? `dedi · load ${s.load.toFixed(2)}` : 'dedi', vals: last.map((x) => x.cpu) },
    mem: { v: num(s?.mem), n: s?.mem, d: s?.used ? `dedi · ${(s.used / 1e9).toFixed(1)} of ${Math.round(s.total / 1e9)} GB` : 'dedi', vals: last.map((x) => x.mem) },
    net: { v: rate(s?.rx), d: s?.tx != null ? `dedi · ↑ ${rate(s.tx)} out` : 'dedi', vals: last.map((x) => x.rx), second: last.map((x) => x.tx) },
    ping: {
      v: fresh ? (lastPing.ms == null ? 'lost' : String(Math.round(lastPing.ms))) : '—',
      n: fresh ? lastPing.ms : null,
      d: fresh ? `to 1.1.1.1 · ${loss}% loss` : live.probe?.at ? `probe idle · last report ${ago(now - live.probe.at)} ago` : 'home probe not set up',
      vals: perSecond(live.pings, 'ms', 60, now),
    },
    ssh: { v: ssh ? String(ssh.ten) : '—', d: ssh ? `10 min · ${ssh.f2b.active ? `${ssh.bans.length} banned` : 'fail2ban off'}` : '', vals: ssh?.buckets ?? [], max: Math.max(3, ...(ssh?.buckets ?? [0])) },
  };
}

function renderKpis() {
  const k = kpiModel();
  setV('#kCpu', k.cpu.v);
  spark($('#sCpu'), k.cpu.vals, C.blue, { max: 100 });
  $('#kCpuD').textContent = k.cpu.d;
  setV('#kMem', k.mem.v);
  spark($('#sMem'), k.mem.vals, C.violet, { min: 0, max: 100 });
  $('#kMemD').textContent = k.mem.d;
  setV('#kNet', k.net.v);
  $('#kNetD').textContent = k.net.d;
  spark($('#sNet'), k.net.vals, C.green, { second: k.net.second });
  setV('#kPing', k.ping.v);
  spark($('#sPing'), k.ping.vals, C.green, { min: 0 });
  $('#kPingD').textContent = k.ping.d;
  setV('#kSsh', k.ssh.v);
  spark($('#sSsh'), k.ssh.vals, C.amber, { bars: true, max: k.ssh.max });
  $('#kSshD').textContent = k.ssh.d;
}

function stepRow(s, j, now) {
  const icon = s.state === 'done' ? ic('circle-check') : '';
  const ms = s.state === 'done' ? fmtDur(s.ms) : s.state === 'run' ? `${((now - j.start) / 1000).toFixed(1)} s` : '';
  return h`<div class="step ${s.state}"><span class="si">${icon}</span><span>${s.label} <span class="sd">· ${s.d}</span></span><span class="ms">${ms}</span></div>`;
}

const RING = 100.5;
function renderJobs() {
  const el = $('#jobs');
  const now = live.now();
  const jobs = live.jobs;
  $('#jobCount').textContent = jobs.length ? `${jobs.length} running` : '';
  if (!jobs.length) {
    const n = live.sched.filter((s) => s.next && s.every < 86400000).sort((a, b) => a.next - b.next)[0];
    const lastRun = [...live.events].reverse().find((e) => e.det?.kind === 'run');
    const frac = n ? clamp(1 - (n.next - now) / n.every, 0, 1) : 0;
    setHtml(
      el,
      h`<div class="idle"><svg class="ring2" viewBox="0 0 38 38" aria-hidden="true"><defs><linearGradient id="lrg"><stop offset="0" stop-color="#4f7cf0"/><stop offset="1" stop-color="#8a63ea"/></linearGradient></defs><circle cx="19" cy="19" r="16" fill="none" stroke="rgba(255,255,255,.08)" stroke-width="3"/><circle cx="19" cy="19" r="16" fill="none" stroke="url(#lrg)" stroke-width="3" stroke-linecap="round" stroke-dasharray="${(frac * RING).toFixed(1)} ${RING}" transform="rotate(-90 19 19)"/></svg><div><b>${live.connected ? 'Waiting for the next job' : 'Not connected'}</b><small>${n ? `${n.name} in ${cd(n.next - now)}` : ''}${lastRun ? ` · last run took ${lastRun.meta.split(' · ')[0]}` : ''}</small></div></div>`,
    );
    return;
  }
  setHtml(
    el,
    h`${jobs.map((j) => {
      const elapsed = now - j.start;
      const p = j.p != null ? j.p : j.est ? Math.min(0.95, elapsed / j.est) : null;
      const body = j.steps ? h`<div class="steps">${j.steps.map((s) => stepRow(s, j, now))}</div>` : j.sub ? h`<div class="jsub">${j.sub}</div>` : '';
      return h`<div class="job"><div class="jh">${ic(j.icon)}<b>${j.title}</b><span class="r">${(Math.max(0, elapsed) / 1000).toFixed(1)} s</span></div><div class="prog${p == null ? ' ind' : ''}"><i style="width:${p == null ? 30 : (clamp(p, 0, 1) * 100).toFixed(1)}%"></i></div>${body}</div>`;
    })}`,
  );
}

function renderSched() {
  const now = live.now();
  setHtml(
    $('#sched'),
    h`${live.sched.map((s) => {
      const left = s.next == null ? null : s.next - now;
      const frac = left == null ? 0 : 1 - left / s.every;
      const right = s.running ? 'running' : left == null ? '—' : left <= 0 ? 'starting' : cd(left);
      return h`<div class="sch${s.running ? ' running' : ''}${s.late ? ' late' : ''}"><div><div class="n">${ic(s.icon)}${s.name}</div><div class="e">${s.label}</div></div><div class="c${!s.running && left != null && left < 10000 ? ' soon' : ''}">${right}</div><div class="bar"><i style="width:${(clamp(s.running ? 1 : frac, 0, 1) * 100).toFixed(1)}%"></i></div></div>`;
    })}`,
  );
}

function renderSsh() {
  const s = live.ssh;
  if (!s) return;
  const now = live.now();
  $('#sshMin').textContent = s.min;
  $('#sshBanned').textContent = s.f2b.active ? s.bans.length : 'off';
  $('#sshLast').textContent = s.lastLogin ? ago(now - s.lastLogin.t) : '—';
  $('#sshLast').parentElement.title = s.lastLogin ? `${s.lastLogin.user} from ${s.lastLogin.ip}` : '';
  $('#f2bLabel').textContent = s.f2b.active ? `fail2ban · ${s.f2b.maxretry ?? '?'} tries, ${banLen(s.f2b.bantime)}` : s.f2b.installed ? 'fail2ban is stopped' : s.f2b.installed === false ? 'fail2ban not installed' : '';
  setHtml($('#tried'), s.users.length ? h`${s.users.map(([u, n]) => h`<span>${u}<b>×${n}</b></span>`)}` : h`<span class="none">none</span>`);
  renderBans();
}

function renderBans() {
  const s = live.ssh;
  if (!s) return;
  const now = live.now();
  if (!s.f2b.active) {
    setHtml($('#bans'), h`<div class="note-sm">${s.f2b.installed ? 'fail2ban is installed but not running, so nobody gets banned.' : "fail2ban isn't installed, so addresses that keep failing are never blocked."}</div>`);
    return;
  }
  if (!s.bans.length) {
    setHtml($('#bans'), h`<div class="note-sm good">Nobody is banned right now.</div>`);
    return;
  }
  const span = (s.f2b.bantime ?? 600) * 1000;
  setHtml(
    $('#bans'),
    h`${s.bans.map(
      (b) =>
        h`<div class="ban"><div><div class="ip">${b.ip}</div><div class="why">${b.user ? `tried ${b.user} · ` : ''}banned ${hms(b.at)}</div></div><div class="cd">${b.until ? `unban in ${cd(b.until - now)}` : 'permanent'}</div><div class="bar"><i style="width:${b.until ? (clamp((b.until - now) / span, 0, 1) * 100).toFixed(1) : 100}%"></i></div></div>`,
    )}`,
  );
}

function renderChart() {
  const el = $('#lchart');
  const svg = $('#lchartSvg');
  const tip = $('#ltip');
  const W = el.clientWidth;
  const H = el.clientHeight;
  if (!W || !H) return;
  const L = 34;
  const R = 6;
  const T = 6;
  const B = 22;
  const now = live.now();
  const t1 = live.samples.at(-1)?.t ?? now;
  const t0 = t1 - rangeSec * 1000;
  const data = live.samples.filter((d) => d.t >= t0);
  const xt = (t) => L + ((t - t0) / (t1 - t0)) * (W - L - R);
  const y = (v) => T + (1 - clamp(v, 0, 100) / 100) * (H - T - B);
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  let out = '';
  for (const v of [0, 25, 50, 75, 100]) out += `<line x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}" stroke="rgba(150,165,255,${v ? 0.07 : 0.16})"/><text class="xl" x="${L - 8}" y="${y(v) + 3.5}" text-anchor="end">${v}%</text>`;
  const bands = [...live.runs, ...live.jobs.filter((j) => j.kind === 'collector').map((j) => ({ start: j.start, end: now }))];
  for (const r of bands) {
    if (r.end < t0 || r.start > t1) continue;
    const a = xt(Math.max(r.start, t0));
    const b = xt(Math.min(r.end, t1));
    out += `<rect x="${a.toFixed(1)}" y="${T}" width="${Math.max(2, b - a).toFixed(1)}" height="${H - T - B}" fill="rgba(144,133,233,.13)" rx="2"/>`;
  }
  const path = (k) => {
    let d = '';
    let pen = false;
    let prevT = 0;
    for (const p of data) {
      if (p[k] == null || p.t - prevT > 3000) pen = false;
      prevT = p.t;
      if (p[k] == null) continue;
      d += `${pen ? 'L' : 'M'}${xt(p.t).toFixed(1)},${y(p[k]).toFixed(1)}`;
      pen = true;
    }
    return d;
  };
  out += `<path d="${path('mem')}" fill="none" stroke="${C.violet}" stroke-width="2" stroke-linejoin="round"/><path d="${path('cpu')}" fill="none" stroke="${C.blue}" stroke-width="2" stroke-linejoin="round"/>`;
  const ticks = rangeSec === 60 ? [60, 45, 30, 15, 0] : rangeSec === 180 ? [180, 120, 60, 0] : [600, 480, 360, 240, 120, 0];
  for (const s of ticks) out += `<text class="xl" x="${xt(t1 - s * 1000).toFixed(1)}" y="${H - 5}" text-anchor="${s === 0 ? 'end' : s === rangeSec ? 'start' : 'middle'}">${s === 0 ? 'now' : s % 60 === 0 ? `−${s / 60} min` : `−${s} s`}</text>`;
  const last = data.at(-1);
  if (last?.cpu != null) out += `<circle cx="${xt(last.t)}" cy="${y(last.cpu)}" r="3.5" fill="${C.blue}" stroke="#0c1020" stroke-width="2"/>`;
  if (last?.mem != null) out += `<circle cx="${xt(last.t)}" cy="${y(last.mem)}" r="3.5" fill="${C.violet}" stroke="#0c1020" stroke-width="2"/>`;
  if (!data.length) out += `<text class="xl" x="${(W + L) / 2}" y="${H / 2}" text-anchor="middle">${live.connected ? 'Waiting for the first samples…' : 'Not connected'}</text>`;

  if (hoverX != null && hoverX >= L && hoverX <= W - R && data.length) {
    const ht = t0 + ((hoverX - L) / (W - L - R)) * (t1 - t0);
    const d = data.reduce((best, p) => (Math.abs(p.t - ht) < Math.abs(best.t - ht) ? p : best), data[0]);
    const x = xt(d.t);
    out += `<line x1="${x}" x2="${x}" y1="${T}" y2="${H - B}" stroke="rgba(238,241,250,.35)" stroke-dasharray="3 3"/>`;
    if (d.cpu != null) out += `<circle cx="${x}" cy="${y(d.cpu)}" r="4" fill="${C.blue}" stroke="#0c1020" stroke-width="2"/>`;
    if (d.mem != null) out += `<circle cx="${x}" cy="${y(d.mem)}" r="4" fill="${C.violet}" stroke="#0c1020" stroke-width="2"/>`;
    const inRun = bands.some((r) => d.t >= r.start && d.t <= r.end);
    setHtml(tip, h`<div class="h">${hms(d.t)}${inRun ? ' · collector running' : ''}</div><div class="r"><span><i style="background:${C.blue}"></i>CPU</span><b class="num">${num(d.cpu)}%</b></div><div class="r"><span><i style="background:${C.violet}"></i>Memory</span><b class="num">${num(d.mem)}%</b></div>`);
    tip.style.opacity = 1;
    tip.style.left = `${Math.min(x + 12, W - 170)}px`;
    tip.style.top = '10px';
  } else tip.style.opacity = 0;
  svg.innerHTML = out;
}
