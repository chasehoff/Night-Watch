// Small helpers shared by every module: DOM, safe HTML templates, icons, formatting, the API client, toasts.

export const $ = (s, el = document) => el.querySelector(s);
export const $$ = (s, el = document) => [...el.querySelectorAll(s)];

// ---------- safe HTML ----------
// h`...` escapes every interpolated value unless it is wrapped in raw() or is itself the result of h``.
const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
export const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ESC[c]);
class Raw {
  constructor(s) {
    this.s = s;
  }
  toString() {
    return this.s;
  }
}
export const raw = (s) => new Raw(String(s ?? ''));
const part = (v) => (v instanceof Raw ? v.s : Array.isArray(v) ? v.map(part).join('') : v == null || v === false || v === true ? '' : esc(v));
export function h(strings, ...vals) {
  let out = strings[0];
  for (let i = 0; i < vals.length; i++) out += part(vals[i]) + strings[i + 1];
  return new Raw(out);
}
export const setHtml = (el, html) => {
  el.innerHTML = String(html);
};

// ---------- icons (Lucide, bundled into icons.js) ----------
const ICONS = window.NW_ICONS ?? {};
const SVG_ATTRS = 'xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"';
export function ic(name, style = '') {
  const inner = ICONS[name] ?? ICONS['circle-help'] ?? '';
  return raw(`<svg ${SVG_ATTRS} class="lucide lucide-${esc(name)}"${style ? ` style="${esc(style)}"` : ''}>${inner}</svg>`);
}
/** Replace <i data-lucide> placeholders in static markup with inline SVGs. */
export function hydrateIcons(root = document) {
  for (const i of root.querySelectorAll('i[data-lucide]')) {
    const t = document.createElement('template');
    t.innerHTML = String(ic(i.dataset.lucide, i.getAttribute('style') ?? ''));
    i.replaceWith(t.content.firstChild);
  }
}
/** An icon as an SVG element positioned inside another SVG (for the network map). */
export function svgIcon(name, x, y, size, color, parent) {
  const g = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  for (const [k, v] of Object.entries({ x: x - size / 2, y: y - size / 2, width: size, height: size, viewBox: '0 0 24 24', fill: 'none', stroke: color, 'stroke-width': 1.75, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' })) g.setAttribute(k, v);
  g.innerHTML = ICONS[name] ?? ICONS['circle-help'] ?? '';
  parent.appendChild(g);
  return g;
}

// ---------- formatting ----------
export const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
export const fmtNum = (n) => (n == null ? '—' : Number(n).toLocaleString('en-US'));
export const fmtTime = (t) => new Date(t).toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' });
export const fmtDate = (t) => new Date(t).toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
export const fmtDateTime = (t) => `${fmtDate(t)}, ${fmtTime(t)}`;
export function fmtWhen(t, now = Date.now()) {
  const d = new Date(t);
  const today = new Date(now);
  if (d.toDateString() === today.toDateString()) return fmtTime(t);
  const y = new Date(now - 86400000);
  if (d.toDateString() === y.toDateString()) return 'Yesterday';
  return fmtDate(t);
}
export function fmtAgo(t, now = Date.now()) {
  if (t == null) return 'never';
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 60) return `${s} s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const hr = Math.round(m / 60);
  if (hr < 48) return `${hr} h ago`;
  return `${Math.round(hr / 24)} days ago`;
}
export function fmtSpan(ms) {
  const m = Math.round(ms / 60000);
  if (m < 60) return `${Math.max(1, m)} min`;
  const hr = Math.round(m / 60);
  if (hr < 48) return `${hr} h`;
  const d = Math.round(hr / 24);
  if (d < 14) return `${d} days`;
  return `${Math.round(d / 7)} wk`;
}
export const fmtMs = (ms) => (ms == null ? '—' : ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.round(ms)} ms`);
export const fmtGB = (b) => (b == null ? '—' : (b / 1e9).toFixed(b >= 1e11 ? 0 : 1).replace(/\.0$/, ''));
export const fmtPct = (p) => (p == null ? '—' : `${Math.round(p)}`);
export const fmtUptime = (s) => (s == null ? '—' : s >= 86400 ? plural(Math.floor(s / 86400), 'day') : s >= 3600 ? `${Math.floor(s / 3600)} h` : `${Math.floor(s / 60)} min`);
export const fmtRate = (v) => (v == null ? '—' : v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2));
export const lastNum = (arr) => {
  for (let i = (arr?.length ?? 0) - 1; i >= 0; i--) if (arr[i] != null) return arr[i];
  return null;
};
export const RANGE_LABEL = { '1h': 'last hour', '24h': 'last 24 h', '7d': 'last 7 days', '30d': 'last 30 days' };
export const STEP_LABEL = (ms) => (ms >= 3600000 ? `${ms / 3600000} h` : `${ms / 60000} min`);

// ---------- API ----------
export class ApiError extends Error {
  constructor(message, status, data) {
    super(message);
    this.status = status;
    this.data = data;
  }
}
let onSignedOut = () => {};
export const setSignedOutHandler = (fn) => {
  onSignedOut = fn;
};
export async function api(path, body) {
  const opt = body === undefined ? { headers: { Accept: 'application/json' } } : { method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-NW': '1' }, body: JSON.stringify(body) };
  opt.credentials = 'same-origin';
  opt.cache = 'no-store';
  let res;
  try {
    res = await fetch(path, opt);
  } catch {
    throw new ApiError('Could not reach Night Watch. Check your connection.', 0, null);
  }
  let data = null;
  try {
    data = await res.json();
  } catch {
    /* empty body */
  }
  if (!res.ok) {
    if (res.status === 401 && data?.signedOut) onSignedOut();
    throw new ApiError(data?.error ?? `Request failed (${res.status}).`, res.status, data);
  }
  return data;
}

// ---------- toasts ----------
export function toast(message, kind = 'good') {
  const root = $('#toasts');
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.setAttribute('role', kind === 'bad' ? 'alert' : 'status');
  setHtml(el, h`${ic(kind === 'bad' ? 'circle-alert' : kind === 'info' ? 'info' : 'circle-check')}<span>${message}</span>`);
  root.appendChild(el);
  setTimeout(() => {
    el.style.transition = 'opacity .3s';
    el.style.opacity = '0';
    setTimeout(() => el.remove(), 320);
  }, kind === 'bad' ? 6000 : 3200);
}

// ---------- base64url for WebAuthn ----------
export function b64u(buf) {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
export function fromB64u(s) {
  const t = String(s).replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(t + '='.repeat((4 - (t.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('Copied');
  } catch {
    toast('Copy failed. Select the text and copy it yourself.', 'bad');
  }
}
