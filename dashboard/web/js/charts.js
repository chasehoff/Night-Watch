// Charts drawn as inline SVG: area/line charts with a crosshair, bar chart, sparklines, the checks ring,
// the home network map and the starfield. One y-axis per chart; gaps in the data stay gaps.
import { $, h, raw, setHtml, svgIcon, fmtTime, fmtDate, plural, fmtAgo } from './util.js';

const NS = 'http://www.w3.org/2000/svg';
const AXIS = '#6c7482';
const GRID = 'rgba(255,255,255,.055)';
const BASE = '#283050';
const SURFACE = '#0c1020';

export function svgEl(tag, attrs = {}, parent) {
  const e = document.createElementNS(NS, tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  if (parent) parent.appendChild(e);
  return e;
}
const text = (parent, attrs, s) => {
  const t = svgEl('text', { fill: AXIS, 'font-size': 11, ...attrs }, parent);
  t.textContent = s;
  return t;
};
export function rng(seed) {
  return () => {
    seed |= 0;
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
let uid = 0;
const nextId = (p) => `${p}${++uid}`;

// ---------- tooltip ----------
let tipFromRegistry = false;
export function showTip(html, x, y) {
  const tip = $('#tip');
  setHtml(tip, html);
  tip.style.position = 'fixed';
  tip.style.opacity = 1;
  const w = tip.offsetWidth;
  const ht = tip.offsetHeight;
  tip.style.left = `${Math.max(8, Math.min(window.innerWidth - w - 12, x + 14))}px`;
  tip.style.top = `${y - ht - 12 < 8 ? y + 18 : y - ht - 12}px`;
}
export function hideTip() {
  $('#tip').style.opacity = 0;
  tipFromRegistry = false;
}
// Tooltips for HTML elements and map nodes: tipAttr(html) returns ` data-tip="k"` for a template.
const tips = new Map();
let tipSeq = 0;
export const resetTips = () => tips.clear();
export const tipKey = (html) => {
  const k = String(++tipSeq);
  tips.set(k, String(html));
  return k;
};
export const tipAttr = (html) => raw(` data-tip="${tipKey(html)}"`);
document.addEventListener('pointermove', (e) => {
  const el = e.target instanceof Element ? e.target.closest('[data-tip]') : null;
  if (el && tips.has(el.dataset.tip)) {
    showTip(tips.get(el.dataset.tip), e.clientX, e.clientY);
    tipFromRegistry = true;
  } else if (tipFromRegistry) hideTip();
});
document.addEventListener('scroll', () => tipFromRegistry && hideTip(), { passive: true });

// ---------- shapes ----------
export function smooth(pts) {
  if (pts.length < 2) return '';
  let d = `M${pts[0][0]},${pts[0][1]}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[i - 1] || pts[i];
    const p1 = pts[i];
    const p2 = pts[i + 1];
    const p3 = pts[i + 2] || p2;
    const t = 0.18;
    d += ` C${p1[0] + (p2[0] - p0[0]) * t},${p1[1] + (p2[1] - p0[1]) * t} ${p2[0] - (p3[0] - p1[0]) * t},${p2[1] - (p3[1] - p1[1]) * t} ${p2[0]},${p2[1]}`;
  }
  return d;
}
/** Runs of consecutive non-null points: [[ [x,y], ... ], ...] */
function segments(data, x, y) {
  const out = [];
  let cur = [];
  data.forEach((v, i) => {
    if (v == null) {
      if (cur.length) out.push(cur);
      cur = [];
    } else cur.push([x(i), y(v)]);
  });
  if (cur.length) out.push(cur);
  return out;
}
/** A y-scale with round tick steps. */
function yScale(dataMax, ticks, fixedMax, minMax) {
  if (fixedMax) return { max: fixedMax, step: fixedMax / ticks, n: ticks };
  const top = Math.max(dataMax, minMax) * 1.12;
  const rawStep = top / ticks;
  const p = 10 ** Math.floor(Math.log10(rawStep));
  const m = rawStep / p;
  const step = (m <= 1 ? 1 : m <= 2 ? 2 : m <= 2.5 ? 2.5 : m <= 5 ? 5 : 10) * p;
  const n = Math.max(1, Math.ceil(top / step - 1e-9));
  return { max: step * n, step, n };
}

// ---------- time axis ----------
const hourLabel = (hr) => (hr === 0 ? 'Midnight' : hr === 12 ? 'Noon' : `${hr % 12 || 12} ${hr < 12 ? 'AM' : 'PM'}`);
const dayNum = (d) => Math.floor((d.getTime() - d.getTimezoneOffset() * 60000) / 86400000);
const TICK = {
  '1h': { key: (d) => Math.floor((d.getHours() * 60 + d.getMinutes()) / 15), label: (d) => fmtTime(d).replace(/ [AP]M$/, '') },
  '24h': { key: (d) => `${d.toDateString()} ${Math.floor(d.getHours() / 6)}`, label: (d) => hourLabel(d.getHours()) },
  '7d': { key: (d) => d.toDateString(), label: (d) => d.toLocaleDateString('en-US', { weekday: 'short' }) },
  '30d': { key: (d) => Math.floor(dayNum(d) / 5), label: (d) => fmtDate(d) },
};
export const tipTime = (t, range) => (range === '7d' || range === '30d' ? `${fmtDate(t)}, ${fmtTime(t)}` : fmtTime(t));
function timeTicks(t, range) {
  const spec = TICK[range] ?? TICK['24h'];
  const out = [];
  for (let i = 1; i < t.length; i++) if (spec.key(new Date(t[i])) !== spec.key(new Date(t[i - 1]))) out.push({ i, label: spec.label(new Date(t[i])) });
  return out;
}

/**
 * Area chart with smooth 2px lines, a soft fill, a crosshair tooltip and optional event markers.
 * series: [{ name, color, data: [..null..], fill }]; t: bucket start times; markers: [{ t, label }]
 */
export function areaChart(el, { t, range, step, series, max: fixedMax, minMax = 1, unit = '', fmt = (v) => String(Math.round(v)), ticks = 4, markers = [], empty = 'No data for this range yet' }) {
  el.innerHTML = '';
  const W = el.clientWidth;
  const H = el.clientHeight;
  if (!W || !H || !t?.length) return;
  const n = t.length;
  const vals = series.flatMap((s) => s.data.filter((v) => v != null));
  const sc = yScale(vals.length ? Math.max(...vals) : 0, ticks, fixedMax, minMax);
  const tickVals = Array.from({ length: sc.n + 1 }, (_, k) => sc.step * k);
  const labelOf = (v, k) => fmt(v) + (k === sc.n ? unit : '');
  const L = 14 + Math.max(...tickVals.map((v, k) => labelOf(v, k).length)) * 6.2;
  const B = 22;
  const T = 6;
  const Rr = 8;
  const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': series.map((s) => s.name).join(' and ') }, el);
  const defs = svgEl('defs', {}, svg);
  const x = (i) => L + (n <= 1 ? 0 : (i / (n - 1)) * (W - L - Rr));
  const y = (v) => T + (1 - v / sc.max) * (H - T - B);
  tickVals.forEach((v, k) => {
    const yy = y(v);
    svgEl('line', { x1: L, x2: W - Rr, y1: yy, y2: yy, stroke: k === 0 ? BASE : GRID, 'stroke-width': 1 }, svg);
    text(svg, { x: L - 8, y: yy + 4, 'text-anchor': 'end' }, labelOf(v, k));
  });
  let lastX = -1e9;
  for (const tk of timeTicks(t, range)) {
    const xx = x(tk.i);
    if (xx < L + 16 || xx > W - Rr - 16 || xx - lastX < 56) continue;
    text(svg, { x: xx, y: H - 4, 'text-anchor': 'middle' }, tk.label);
    lastX = xx;
  }
  // event markers (deploys)
  const t0 = t[0];
  const tN = t[n - 1] + step;
  const xt = (tt) => L + ((tt - t0) / (tN - t0)) * (W - L - Rr);
  const inRange = markers.filter((m) => m.t >= t0 && m.t <= tN).sort((a, b) => a.t - b.t).slice(-20);
  inRange.forEach((m, k) => {
    const mx = xt(m.t);
    svgEl('line', { x1: mx, x2: mx, y1: T, y2: H - B, stroke: 'rgba(255,255,255,.18)', 'stroke-dasharray': '3 4' }, svg);
    if (k === inRange.length - 1) {
      const right = mx > W * 0.6;
      const lbl = m.label.length > 28 ? `${m.label.slice(0, 26)}…` : m.label;
      text(svg, { x: right ? mx - 6 : mx + 6, y: T + 11, 'text-anchor': right ? 'end' : 'start', fill: '#a3abb8' }, inRange.length > 1 ? `${lbl} +${inRange.length - 1}` : lbl);
    }
  });
  if (!vals.length) {
    text(svg, { x: L + (W - L - Rr) / 2, y: T + (H - T - B) / 2 + 4, 'text-anchor': 'middle', fill: '#a3abb8', 'font-size': 12 }, empty);
    return;
  }
  for (const s of series) {
    const segs = segments(s.data, x, y);
    const gid = nextId('g');
    const lg = svgEl('linearGradient', { id: gid, x1: 0, x2: 0, y1: 0, y2: 1 }, defs);
    svgEl('stop', { offset: '0%', 'stop-color': s.color, 'stop-opacity': s.fill ?? 0.22 }, lg);
    svgEl('stop', { offset: '100%', 'stop-color': s.color, 'stop-opacity': 0 }, lg);
    for (const pts of segs) {
      if (pts.length === 1) {
        svgEl('circle', { cx: pts[0][0], cy: pts[0][1], r: 2.5, fill: s.color }, svg);
        continue;
      }
      const line = smooth(pts);
      svgEl('path', { d: `${line} L${pts.at(-1)[0]},${y(0)} L${pts[0][0]},${y(0)} Z`, fill: `url(#${gid})` }, svg);
      svgEl('path', { d: line, fill: 'none', stroke: s.color, 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }, svg);
    }
    const last = segs.at(-1)?.at(-1);
    if (last) svgEl('circle', { cx: last[0], cy: last[1], r: 4, fill: s.color, stroke: SURFACE, 'stroke-width': 2 }, svg);
  }
  const cross = svgEl('line', { y1: T, y2: H - B, stroke: 'rgba(255,255,255,.28)', opacity: 0 }, svg);
  const dots = series.map((s) => svgEl('circle', { r: 4.5, fill: s.color, stroke: SURFACE, 'stroke-width': 2, opacity: 0 }, svg));
  const hit = svgEl('rect', { x: L, y: 0, width: W - L - Rr, height: H - B, fill: 'transparent' }, svg);
  hit.addEventListener('pointermove', (e) => {
    const r = svg.getBoundingClientRect();
    const px = (e.clientX - r.left) * (W / r.width);
    const i = Math.max(0, Math.min(n - 1, Math.round(((px - L) / (W - L - Rr)) * (n - 1))));
    cross.setAttribute('x1', x(i));
    cross.setAttribute('x2', x(i));
    cross.setAttribute('opacity', 1);
    dots.forEach((d, si) => {
      const v = series[si].data[i];
      d.setAttribute('opacity', v == null ? 0 : 1);
      if (v != null) {
        d.setAttribute('cx', x(i));
        d.setAttribute('cy', y(v));
      }
    });
    const here = inRange.filter((m) => m.t >= t[i] && m.t < t[i] + step);
    showTip(
      h`<div class="h">${tipTime(t[i], range)}</div>${series.map((s) => h`<div class="r"><span><i style="background:${s.color}"></i>${s.name}</span><b class="num">${s.data[i] == null ? 'no data' : fmt(s.data[i]) + unit}</b></div>`)}${here.map((m) => h`<div class="r muted" style="margin-top:4px">${m.label}</div>`)}`,
      e.clientX,
      e.clientY,
    );
  });
  hit.addEventListener('pointerleave', () => {
    cross.setAttribute('opacity', 0);
    dots.forEach((d) => d.setAttribute('opacity', 0));
    hideTip();
  });
}

/** Hourly bars, e.g. failed SSH attempts. data: [{ t, n }] */
export function barChart(el, data, { color = '#3987e5', label = 'Failed attempts' } = {}) {
  el.innerHTML = '';
  const W = el.clientWidth;
  const H = el.clientHeight;
  if (!W || !H || !data.length) return;
  const B = 22;
  const T = 6;
  const n = data.length;
  const sc = yScale(Math.max(...data.map((d) => d.n)), 2, null, 10);
  const L = 14 + String(sc.max).length * 6.4;
  const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': label }, el);
  const y = (v) => T + (1 - v / sc.max) * (H - T - B);
  for (let k = 0; k <= sc.n; k++) {
    const v = sc.step * k;
    svgEl('line', { x1: L, x2: W, y1: y(v), y2: y(v), stroke: k === 0 ? BASE : GRID }, svg);
    text(svg, { x: L - 8, y: y(v) + 4, 'text-anchor': 'end' }, String(v));
  }
  const slot = (W - L) / n;
  const bw = Math.max(2, Math.min(18, slot - 4));
  const r = Math.min(4, bw / 2);
  data.forEach((d, i) => {
    const cx = L + slot * i + slot / 2;
    const top = y(d.n);
    const hgt = y(0) - top;
    const hr = new Date(d.t).getHours();
    const p = svgEl('path', { fill: color, opacity: 0.85 }, svg);
    if (d.n > 0 && hgt >= r) p.setAttribute('d', `M${cx - bw / 2},${y(0)} V${top + r} Q${cx - bw / 2},${top} ${cx - bw / 2 + r},${top} H${cx + bw / 2 - r} Q${cx + bw / 2},${top} ${cx + bw / 2},${top + r} V${y(0)} Z`);
    else if (d.n > 0) p.setAttribute('d', `M${cx - bw / 2},${y(0)} h${bw} v${-Math.max(1.5, hgt)} h${-bw} Z`);
    if (i % 6 === 0) text(svg, { x: cx, y: H - 4, 'text-anchor': 'middle' }, hourLabel(hr));
    const hit = svgEl('rect', { x: cx - slot / 2, y: 0, width: slot, height: H - B, fill: 'transparent' }, svg);
    hit.addEventListener('pointermove', (e) => {
      p.setAttribute('opacity', 1);
      showTip(h`<div class="h">${hourLabel(hr)} – ${hourLabel((hr + 1) % 24)}</div><div class="r"><span>${label}</span><b class="num">${d.n.toLocaleString('en-US')}</b></div>`, e.clientX, e.clientY);
    });
    hit.addEventListener('pointerleave', () => {
      p.setAttribute('opacity', 0.85);
      hideTip();
    });
  });
}

/** Sparkline under a KPI tile. */
export function spark(svg, data, color = '#3987e5') {
  svg.innerHTML = '';
  const vals = (data ?? []).filter((v) => v != null);
  if (vals.length < 2) return;
  const W = 200;
  const H = 46;
  let mx = Math.max(...vals) * 1.12;
  let mn = Math.min(...vals) * 0.85;
  if (mx - mn < 1e-9) {
    mx += 1;
    mn -= 1;
  }
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  svg.setAttribute('preserveAspectRatio', 'none');
  const gid = nextId('sp');
  const lg = svgEl('linearGradient', { id: gid, x1: 0, x2: 0, y1: 0, y2: 1 }, svgEl('defs', {}, svg));
  svgEl('stop', { offset: '0%', 'stop-color': color, 'stop-opacity': 0.28 }, lg);
  svgEl('stop', { offset: '100%', 'stop-color': color, 'stop-opacity': 0 }, lg);
  const n = data.length;
  const segs = segments(data, (i) => (i / (n - 1)) * W, (v) => H - 2 - ((v - mn) / (mx - mn)) * (H - 8));
  for (const pts of segs) {
    if (pts.length < 2) continue;
    const d = smooth(pts);
    svgEl('path', { d: `${d} L${pts.at(-1)[0]},${H} L${pts[0][0]},${H} Z`, fill: `url(#${gid})` }, svg);
    svgEl('path', { d, fill: 'none', stroke: color, 'stroke-width': 1.6, 'vector-effect': 'non-scaling-stroke' }, svg);
  }
}

/** The checks ring: critical, warnings, to confirm, passing. */
export function ring(svg, r) {
  svg.innerHTML = '';
  const C = 2 * Math.PI * 15.5;
  svgEl('circle', { cx: 18, cy: 18, r: 15.5, fill: 'none', stroke: 'rgba(255,255,255,.06)', 'stroke-width': 3.2 }, svg);
  if (!r.total) return;
  let off = 0;
  for (const [n, c] of [[r.crit, '#d03b3b'], [r.warn, '#fab219'], [r.confirm, '#9085e9'], [r.pass, '#0ca30c']]) {
    if (!n) continue;
    const len = (n / r.total) * C;
    svgEl('circle', { cx: 18, cy: 18, r: 15.5, fill: 'none', stroke: c, 'stroke-width': 3.2, 'stroke-dasharray': `${Math.max(0.6, len - 1.2)} ${C}`, 'stroke-dashoffset': -off }, svg);
    off += len;
  }
}

// ---------- home network map ----------
const RISKY = { 21: 'FTP', 23: 'Telnet', 2323: 'Telnet', 445: 'SMB', 3389: 'Remote Desktop', 5900: 'VNC', 1883: 'MQTT', 7547: 'TR-069' };
// The part of an address that differs inside the home subnet: ".56" on a /24, "69.56" on anything bigger.
const shortIp = (ip, cidr) => {
  if (!ip) return '';
  const bits = Number(String(cidr ?? '').split('/')[1] ?? 24);
  const o = ip.split('.');
  return bits >= 24 ? `.${o[3]}` : bits >= 16 ? `${o[2]}.${o[3]}` : ip;
};
export function deviceTip(d, now) {
  return h`<div style="font-weight:500;margin-bottom:4px">${d.name ?? d.hostname ?? 'Unknown device'}</div><div class="r"><span class="muted">IP</span><span class="mono">${d.ip}</span></div><div class="r"><span class="muted">MAC</span><span class="mono">${d.mac.toUpperCase()}</span></div>${d.hostname && d.name ? h`<div class="r"><span class="muted">Hostname</span><span>${d.hostname}</span></div>` : ''}<div class="r"><span class="muted">${d.online ? 'First seen' : 'Last seen'}</span><span>${fmtAgo(d.online ? d.firstSeen : d.lastSeen, now)}</span></div>${d.ports.length ? h`<div class="r"><span class="muted">Open</span><span>${d.ports.map((p) => `${p}${RISKY[p] ? ` ${RISKY[p]}` : ''}`).join(', ')}</span></div>` : ''}${d.isNew ? h`<div class="r" style="margin-top:4px;color:var(--warn-ink)">New · click to name it</div>` : ''}`;
}
export function drawMap(el, home, now) {
  el.innerHTML = '';
  const W = el.clientWidth;
  const H = el.clientHeight;
  if (!W || !H) return;
  const probe = home.probe;
  const router = home.devices.find((d) => d.router);
  const others = home.devices.filter((d) => !d.router);
  const shownPool = others.filter((d) => d.online || d.isNew);
  const pool = shownPool.length ? shownPool : others;
  const cx = W / 2;
  const cy = H / 2 + 18;
  const RX = W / 2 - 54;
  const RY = (H / 2 - 40) * 0.92;
  const start = Math.PI * 0.62;
  const span = Math.PI * 1.76;
  // Walk the ellipse so nodes sit at equal distances along it; equal angles bunch them up at the sides.
  const steps = 360;
  const track = [{ a: start, len: 0 }];
  for (let k = 1; k <= steps; k++) {
    const a = start + (span * k) / steps;
    const p = track[k - 1];
    const dx = RX * (Math.cos(a) - Math.cos(p.a));
    const dy = RY * (Math.sin(a) - Math.sin(p.a));
    track.push({ a, len: p.len + Math.hypot(dx, dy) });
  }
  const arc = track[steps].len;
  const cap = Math.max(1, Math.min(W < 420 ? 8 : W < 640 ? 11 : 14, Math.floor(arc / 62) + 1));
  const devs = pool.slice(0, cap);
  const hidden = others.length - devs.length;
  const cidr = probe?.net?.cidr;
  const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': `Home network map, ${plural(home.online, 'device')} online` }, el);
  const defs = svgEl('defs', {}, svg);
  const rg = svgEl('radialGradient', { id: 'rglow' }, defs);
  svgEl('stop', { offset: '0%', 'stop-color': '#3987e5', 'stop-opacity': 0.35 }, rg);
  svgEl('stop', { offset: '100%', 'stop-color': '#3987e5', 'stop-opacity': 0 }, rg);
  [0.42, 0.72].forEach((k) => svgEl('ellipse', { cx, cy, rx: (W / 2 - 50) * k + 30, ry: (H / 2 - 40) * k + 20, fill: 'none', stroke: 'rgba(255,255,255,.04)' }, svg));

  // internet link with latency
  const ix = cx;
  const iy = 26;
  const live = probe?.online;
  const inet = svgEl('path', { d: `M${ix},${iy + 14} L${cx},${cy - 28}`, stroke: live ? '#3987e5' : '#6c7482', 'stroke-width': 1.5, 'stroke-dasharray': '4 5', fill: 'none', opacity: 0.8 }, svg);
  if (live) svgEl('animate', { attributeName: 'stroke-dashoffset', from: 18, to: 0, dur: '1s', repeatCount: 'indefinite' }, inet);
  const my = (iy + 14 + cy - 28) / 2;
  const latTxt = live && probe.latency?.ms != null ? `${Math.round(probe.latency.ms)} ms` : live ? 'no reply' : 'offline';
  const pillW = Math.max(48, latTxt.length * 7 + 14);
  svgEl('rect', { x: cx - pillW / 2, y: my - 9, width: pillW, height: 18, rx: 9, fill: SURFACE, stroke: 'rgba(150,165,255,.18)' }, svg);
  text(svg, { x: cx, y: my + 4, 'text-anchor': 'middle', fill: live ? '#86b6ef' : '#a3abb8' }, latTxt);
  svgEl('circle', { cx: ix, cy: iy, r: 15, fill: '#11162a', stroke: 'rgba(255,255,255,.14)' }, svg);
  svgIcon('globe', ix, iy, 15, '#a3abb8', svg);

  let k = 0;
  const pos = devs.map((d, i) => {
    let a = Math.PI / 2;
    if (devs.length > 1) {
      const want = (arc * i) / (devs.length - 1);
      while (k < steps && track[k + 1].len < want) k++;
      a = track[Math.min(k + 1, steps)].a;
    }
    return { d, x: cx + RX * Math.cos(a), y: cy + RY * Math.sin(a) };
  });
  const animate = new Set([0, Math.floor(devs.length / 2), devs.length - 1]);
  pos.forEach(({ d, x, y }, i) => {
    svgEl('line', { x1: cx, y1: cy, x2: x, y2: y, stroke: d.isNew ? '#fab219' : d.notMine ? '#d03b3b' : 'rgba(255,255,255,.09)', 'stroke-width': d.isNew || d.notMine ? 1.4 : 1, 'stroke-dasharray': d.isNew || d.notMine ? '3 4' : d.online ? '' : '2 4' }, svg);
    if (live && d.online && animate.has(i)) {
      const c = svgEl('circle', { r: 2.2, fill: '#3987e5' }, svg);
      svgEl('animateMotion', { dur: `${2 + i * 0.3}s`, repeatCount: 'indefinite', path: `M${cx},${cy} L${x},${y}` }, c);
    }
  });
  svgEl('circle', { cx, cy, r: 46, fill: 'url(#rglow)' }, svg);
  const rg2 = svgEl('g', router ? { style: 'cursor:pointer', 'data-act': 'name-device', 'data-mac': router.mac } : {}, svg);
  if (router) rg2.setAttribute('data-tip', tipKey(deviceTip(router, now)));
  svgEl('circle', { cx, cy, r: 26, fill: '#11162a', stroke: '#3987e5', 'stroke-width': 1.5 }, rg2);
  svgIcon('router', cx, cy, 20, '#eef0f4', rg2);
  const gw = probe?.net?.gateway ?? router?.ip;
  text(svg, { x: cx, y: cy + 42, 'text-anchor': 'middle', fill: '#eef0f4', 'font-size': 12, 'font-weight': 500 }, `${router?.named ? router.name : 'Router'}${gw ? ` · ${shortIp(gw, cidr)}` : ''}`);

  for (const { d, x, y } of pos) {
    const g = svgEl('g', { style: 'cursor:pointer', 'data-act': 'name-device', 'data-mac': d.mac, tabindex: 0, role: 'button', 'aria-label': `${d.name ?? 'Unknown device'} ${d.ip}` }, svg);
    g.setAttribute('data-tip', tipKey(deviceTip(d, now)));
    if (d.isNew) {
      const p = svgEl('circle', { cx: x, cy: y, r: 18, fill: 'none', stroke: '#fab219' }, g);
      svgEl('animate', { attributeName: 'r', values: '18;28', dur: '1.8s', repeatCount: 'indefinite' }, p);
      svgEl('animate', { attributeName: 'opacity', values: '.8;0', dur: '1.8s', repeatCount: 'indefinite' }, p);
    }
    svgEl('circle', { cx: x, cy: y, r: 18, fill: d.isNew ? 'rgba(250,178,25,.12)' : '#11162a', stroke: d.isNew ? '#fab219' : d.notMine ? '#d03b3b' : d.self ? '#9085e9' : 'rgba(255,255,255,.14)', opacity: d.online ? 1 : 0.6 }, g);
    svgIcon(d.icon, x, y, 16, d.isNew ? '#fcca5c' : d.online ? '#c8cdd6' : '#6c7482', g);
    const risky = d.ports.some((p) => RISKY[p]);
    svgEl('circle', { cx: x + 13, cy: y - 13, r: 4, fill: d.notMine ? '#d03b3b' : risky ? '#fab219' : d.online ? '#0ca30c' : '#6c7482', stroke: SURFACE, 'stroke-width': 2 }, g);
    text(g, { x, y: y + 32, 'text-anchor': 'middle', fill: d.isNew ? '#fcca5c' : '#a3abb8' }, shortIp(d.ip, cidr));
  }
  if (hidden > 0) {
    const a = document.createElement('a');
    a.className = 'badge b-mute more';
    a.href = '#security/devices';
    a.textContent = `+${hidden} more`;
    el.appendChild(a);
  }
}

// ---------- starfield ----------
export function stars() {
  const s = $('#stars');
  if (!s || s.childNodes.length) return;
  const r = rng(42);
  const W = 1600;
  const H = 1000;
  s.setAttribute('viewBox', `0 0 ${W} ${H}`);
  s.setAttribute('preserveAspectRatio', 'xMidYMin slice');
  for (let i = 0; i < 120; i++) {
    const c = svgEl('circle', { cx: (r() * W).toFixed(1), cy: (r() * H * 0.8).toFixed(1), r: (0.45 + r() * r() * 1.15).toFixed(2), fill: '#dfe6ff', opacity: (0.1 + r() * 0.45).toFixed(2) }, s);
    if (r() < 0.2) {
      c.classList.add('tw');
      c.style.animationDelay = `${(r() * 5).toFixed(2)}s`;
    }
  }
}
