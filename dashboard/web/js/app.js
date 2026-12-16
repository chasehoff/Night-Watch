// App shell: sign-in, routing, data loading, polling and every delegated click.
import { $, $$, h, ic, hydrateIcons, setHtml, api, setSignedOutHandler, toast, b64u, fromB64u, copyText } from './util.js';
import { stars, resetTips, hideTip } from './charts.js';
import { pages, probeBox, findDomId } from './pages.js';
import { showModal, openPalette, closeModal, modalOpen } from './modals.js';
import { live, livePage, eventToast } from './live.js';
import { wallPage, device, watchIdle } from './wall.js';
import { clientsPage, redrawList } from './clients.js';

window.NW_STARTED = true; // compat.js shows a "browser too old" note if this never runs

const PAGES = ['overview', 'live', 'clients', 'security', 'alerts', 'settings', 'wall'];
pages.live = livePage;
pages.wall = wallPage;
pages.clients = clientsPage;
const JUMPS = { overview: ['home', 'dedi', 'sites'], security: ['devices'] };
const RANGES = ['1h', '24h', '7d', '30d'];
const POLL_MS = 30000;

const storedRange = (() => {
  try {
    return localStorage.getItem('nw.range');
  } catch {
    return null;
  }
})();
const S = { view: null, range: RANGES.includes(storedRange) ? storedRange : '24h', page: 'overview', jump: null, cfilter: 'all', cq: '', findTab: 'open', checksOpen: false, signedIn: false, user: null };

// ---------------- routing ----------------
function parseHash() {
  const [p, j] = location.hash.replace(/^#\/?/, '').split('/');
  const page = PAGES.includes(p) ? p : 'overview';
  // #clients/<slug> picks a client
  if (page === 'clients') return { page, jump: /^[a-z0-9-]{1,80}$/.test(j ?? '') ? j : null };
  return { page, jump: JUMPS[page]?.includes(j) ? j : null };
}
function scrollToJump(smooth = true) {
  if (S.page === 'clients') {
    // Picking a client: bring its detail into view when the list sits above it (narrow screens) or it starts above the fold
    const d = document.getElementById('cdetail');
    const top = d ? d.getBoundingClientRect().top : 0;
    if (S.jump && d && (top < 0 || (window.innerWidth <= 1180 && top > window.innerHeight * 0.6))) return d.scrollIntoView({ behavior: smooth ? 'smooth' : 'auto', block: 'start' });
    if (!S.jump) window.scrollTo({ top: 0, behavior: 'auto' });
    return undefined;
  }
  if (S.jump) {
    const el = document.getElementById(S.jump);
    if (el) return el.scrollIntoView({ behavior: smooth ? 'smooth' : 'auto', block: 'start' });
  }
  window.scrollTo({ top: 0, behavior: 'auto' });
}
// The wall view fills the screen: no sidebar, no tab bar.
function setMode() {
  document.body.classList.toggle('wallmode', S.signedIn && S.page === 'wall');
}
function route() {
  const { page, jump } = parseHash();
  const pageChanged = page !== S.page;
  const changed = pageChanged || (page === 'clients' && jump !== S.jump);
  S.page = page;
  S.jump = jump;
  setMode();
  if (!S.view) return;
  if (changed) render();
  else updateChrome();
  scrollToJump(!pageChanged);
}
function go(hash, flashKey) {
  if (flashKey) S.findTab = 'open';
  if (location.hash === hash) route();
  else location.hash = hash;
  if (flashKey) {
    requestAnimationFrame(() => {
      const el = document.getElementById(findDomId(flashKey));
      if (!el) return;
      el.scrollIntoView({ behavior: 'smooth', block: 'center' });
      el.classList.remove('flash');
      void el.offsetWidth;
      el.classList.add('flash');
    });
  }
}

// ---------------- render ----------------
function updateChrome() {
  const v = S.view;
  if (!v) return;
  const exact = `${S.page}/${S.jump}`;
  const hasExact = S.jump && $$(`[data-nav="${exact}"]`).length > 0;
  for (const a of $$('[data-nav]')) {
    const on = hasExact ? a.dataset.nav === exact : a.dataset.nav === S.page;
    a.classList.toggle('on', on);
    if (on) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
  const n = v.findings.length; // everything waiting on the Security page, including items to confirm
  const c = $('#secCount');
  c.textContent = n;
  c.title = `${n} waiting on you`;
  c.classList.toggle('hidden', !n);
  setHtml($('#probeBox'), probeBox(v));
  document.title = v.counts.open ? `(${v.counts.open}) Night Watch` : 'Night Watch';
}
function render() {
  const v = S.view;
  if (!v) return;
  hideTip();
  resetTips();
  const page = pages[S.page];
  const listTop = $('#clist')?.scrollTop ?? 0; // the clients list scrolls on its own; keep its place across refreshes
  setHtml($('#view'), page.html(v, S));
  const list = $('#clist');
  if (list && listTop) list.scrollTop = listTop;
  page.draw?.(v, S);
  setMode();
  updateChrome();
}
function showLoadError(e) {
  setHtml(
    $('#view'),
    h`<div class="top"><div><h1>Night Watch</h1></div></div><div class="card"><div class="empty">${ic('cloud-off')}<b>Can't load the dashboard</b><span>${e.message}</span><button type="button" class="btn primary" data-act="reload">Try again</button></div></div>`,
  );
}

// ---------------- data ----------------
let inflight = null;
async function fetchState() {
  // Plain if, not ??=: older Safari (iPadOS 13) cannot parse logical assignment, and then nothing runs at all.
  if (!inflight)
    inflight = api(`/api/state?range=${encodeURIComponent(S.range)}`).finally(() => {
      inflight = null;
    });
  return inflight;
}
async function load({ scroll = false } = {}) {
  try {
    S.view = await fetchState();
  } catch (e) {
    if (e.status === 401) return;
    if (!S.view) showLoadError(e);
    else toast(e.message, 'bad');
    return;
  }
  render();
  if (scroll) scrollToJump(false);
}
// Safari before 15.4 throws on :focus-visible in matches().
function focusRing(el) {
  try {
    return el.matches(':focus-visible');
  } catch {
    return false;
  }
}
async function poll() {
  if (!S.signedIn || document.hidden) return;
  try {
    S.view = await fetchState();
  } catch {
    return; // keep showing the last good data; the stale chip says so
  }
  const a = document.activeElement;
  const busy = a && a !== document.body && $('#view').contains(a) && (a.matches('input, select, textarea') || focusRing(a));
  // Live, the wall view and Settings keep their own state on screen; only the chrome refreshes under them.
  if (S.page === 'wall') pages.wall.update(S.view);
  if (S.page === 'settings' || S.page === 'live' || S.page === 'wall' || busy) updateChrome();
  else render();
}

// ---------------- sign-in ----------------
function showSignin(data = {}) {
  S.signedIn = false;
  S.view = null;
  setMode();
  live.disconnect();
  closeModal();
  hideTip();
  document.body.classList.remove('booting');
  document.body.classList.add('signin');
  $('#signin').classList.add('on');
  setHtml($('#view'), h`<div class="loading"><div class="spin"></div></div>`);
  $('#setupNote').classList.toggle('hidden', !data.setup);
  const pk = Boolean(data.passkeys && window.PublicKeyCredential);
  $('#passkeyBtn').classList.toggle('hidden', !pk);
  $('#passkeyOr').classList.toggle('hidden', !pk);
  document.title = 'Night Watch';
  const user = $('#loginForm').elements.user;
  (user.value ? $('#loginForm').elements.password : user).focus();
}
function showApp(me = {}) {
  S.signedIn = true;
  S.user = me.user ?? S.user;
  document.body.classList.remove('booting', 'signin');
  $('#signin').classList.remove('on');
  $('#loginErr').textContent = '';
  // A wall tablet opens straight into the wall view (the home-screen app starts with no #page).
  if (device.get('start') && !location.hash.replace('#', '')) history.replaceState(null, '', '#wall');
  ({ page: S.page, jump: S.jump } = parseHash());
  setMode();
  load({ scroll: true });
  live.connect();
}
async function recheck() {
  try {
    showApp(await api('/api/me'));
  } catch (e) {
    if (e.status === 401) showSignin(e.data ?? {});
    else {
      document.body.classList.remove('booting');
      showLoadError(e);
    }
  }
}
// The live stream: new data means a refresh, notable events pop up as toasts on any page.
live.onState = () => poll();
live.onToast = (e) => {
  if (S.page !== 'wall') eventToast(e); // the wall view shows every event in its own stream
};
live.onSignedOut = () => recheck();

setSignedOutHandler(() => {
  if (S.signedIn) toast('Your session ended. Sign in again.', 'info');
  recheck();
});

$('#loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = e.currentTarget;
  const submit = f.querySelector('button[type=submit]');
  const err = $('#loginErr');
  err.textContent = '';
  submit.disabled = true;
  try {
    const r = await api('/api/login', { user: f.elements.user.value.trim(), password: f.elements.password.value });
    f.elements.password.value = '';
    showApp(r);
  } catch (x) {
    err.textContent = x.message;
    if (x.data?.setup) $('#setupNote').classList.remove('hidden');
    f.elements.password.select();
  } finally {
    submit.disabled = false;
  }
});

// ---------------- passkeys ----------------
const passkeyError = (e) =>
  e?.name === 'NotAllowedError' ? 'Passkey sign-in was cancelled or timed out.' : e?.name === 'SecurityError' ? 'Passkeys need the dashboard on its real https address.' : (e?.message ?? 'Passkey sign-in failed.');
async function passkeyLogin() {
  const b = $('#passkeyBtn');
  const err = $('#loginErr');
  if (b.disabled) return;
  err.textContent = '';
  b.disabled = true;
  try {
    const o = await api('/api/passkey/login/options', {});
    const cred = await navigator.credentials.get({ publicKey: { challenge: fromB64u(o.challenge), rpId: o.rpId, timeout: o.timeout, userVerification: o.userVerification } });
    if (!cred) throw new Error('No passkey was chosen.');
    const r = cred.response;
    const me = await api('/api/passkey/login/verify', {
      credential: { id: cred.id, rawId: b64u(cred.rawId), type: cred.type, response: { clientDataJSON: b64u(r.clientDataJSON), authenticatorData: b64u(r.authenticatorData), signature: b64u(r.signature), userHandle: r.userHandle ? b64u(r.userHandle) : null } },
    });
    showApp(me);
  } catch (e) {
    err.textContent = passkeyError(e);
  } finally {
    b.disabled = false;
  }
}
async function registerPasskey(name) {
  const o = await api('/api/passkey/register/options', {});
  const cred = await navigator.credentials.create({
    publicKey: { ...o, challenge: fromB64u(o.challenge), user: { ...o.user, id: fromB64u(o.user.id) }, excludeCredentials: (o.excludeCredentials ?? []).map((c) => ({ ...c, id: fromB64u(c.id) })) },
  });
  if (!cred) throw new Error('No passkey was made.');
  const r = cred.response;
  await api('/api/passkey/register/verify', {
    credential: { id: cred.id, rawId: b64u(cred.rawId), type: cred.type, response: { clientDataJSON: b64u(r.clientDataJSON), attestationObject: b64u(r.attestationObject), transports: r.getTransports?.() ?? [] } },
    name,
  });
}

// ---------------- actions ----------------
const DONE = {
  accept: 'Marked as expected. Undo it any time under Accepted.',
  unaccept: 'Watching it again',
  'accept-ports': 'Ports marked as expected',
  'confirm-accounts': 'Accounts confirmed. A new one will alert you.',
  'confirm-account': 'Account confirmed',
  'confirm-keys': 'Keys saved. Unticked keys stay flagged.',
  'confirm-key': 'Key confirmed',
  'confirm-devices': 'Devices confirmed. New ones will alert you.',
  'name-device': 'Device named',
  'not-mine': 'Marked as not yours. It stays flagged while it is online.',
  'forget-device': 'Device forgotten',
  'accept-dns': 'New DNS servers accepted',
  'accept-gateway': 'New router accepted',
  'assign-project': 'Saved. The client list is up to date.',
};
async function decide(body) {
  try {
    await api('/api/decide', body);
  } catch (e) {
    toast(e.message, 'bad');
    return false;
  }
  closeModal();
  toast(DONE[body.do] ?? 'Saved');
  await load();
  return true;
}
function findingAction(f, a) {
  switch (a.do) {
    case 'accept':
      return decide({ do: 'accept', key: a.key, label: f.title });
    case 'goto':
      return go(`#${a.page}${a.jump ? `/${a.jump}` : ''}`);
    case 'modal':
      return showModal(a.modal, S.view, ctx);
    case 'name-device':
      return showModal(`name-device:${a.mac}`, S.view, ctx);
    default: {
      const body = { do: a.do };
      for (const k of ['key', 'value', 'mac']) if (a[k] !== undefined) body[k] = a[k];
      return decide(body);
    }
  }
}
async function request(path, okMsg) {
  try {
    await api(path, {});
    toast(okMsg);
  } catch (e) {
    toast(e.message, 'bad');
  }
  load();
}
async function act(name, el) {
  switch (name) {
    case 'scan':
      return request('/api/scan', 'Scan requested. Results come in over the next few minutes.');
    case 'test-push':
      return request('/api/test-push', 'Test push queued. It should reach your phone within a minute.');
    case 'revoke-all':
      return request('/api/sessions/revoke-all', 'Signed out every other session');
    case 'logout':
      try {
        await api('/api/logout', {});
      } catch {
        /* signed out either way */
      }
      return recheck();
    case 'passkey-login':
      return passkeyLogin();
    case 'reload':
      return load();
    case 'copy':
      return copyText(el?.dataset.copy ?? '');
    case 'scroll':
      return document.getElementById(el?.dataset.target ?? '')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    case 'cfilter':
      S.cfilter = el.dataset.f;
      for (const b of $$('[data-act=cfilter]')) {
        b.classList.toggle('on', b === el);
        b.setAttribute('aria-pressed', String(b === el));
      }
      return redrawList(S.view, S);
    default:
      return undefined;
  }
}
const ctx = {
  decide,
  reload: () => load(),
  go,
  act,
  registerPasskey,
  get S() {
    return S;
  },
};
function setRange(r) {
  if (!RANGES.includes(r) || r === S.range) return;
  S.range = r;
  try {
    localStorage.setItem('nw.range', r);
  } catch {
    /* private mode */
  }
  for (const b of $$('[data-range]')) {
    b.classList.toggle('on', b.dataset.range === r);
    b.setAttribute('aria-pressed', String(b.dataset.range === r));
  }
  load();
}

document.addEventListener('click', (e) => {
  const link = e.target.closest('a[href^="#"]');
  if (link && link.getAttribute('href') === location.hash) {
    e.preventDefault();
    route();
    return;
  }
  const rb = e.target.closest('[data-range]');
  if (rb) return setRange(rb.dataset.range);
  const el = e.target.closest('[data-act]');
  if (!el || el.disabled || el.getAttribute('aria-disabled') === 'true') return;
  const v = S.view;
  const name = el.dataset.act;
  switch (name) {
    case 'palette':
      return openPalette(v, ctx);
    case 'go':
      return go(el.dataset.href);
    case 'fa': {
      const f = v?.findings.find((x) => x.key === el.dataset.key);
      const a = f?.actions?.[Number(el.dataset.i)];
      return a ? findingAction(f, a) : undefined;
    }
    case 'modal':
      return showModal(el.dataset.modal, v, ctx);
    case 'name-device':
      return showModal(`name-device:${el.dataset.mac}`, v, ctx);
    case 'probe-token':
      return showModal('probe-token', v, ctx);
    case 'passkey-add':
      return showModal('add-passkey', v, ctx);
    case 'passkey-del':
      return showModal(`passkey-del:${el.dataset.id}`, v, ctx);
    case 'modal-close':
      return closeModal();
    case 'find-tab':
      S.findTab = el.dataset.tab;
      return render();
    case 'checks-more':
      S.checksOpen = !S.checksOpen;
      return render();
    case 'accept':
    case 'unaccept':
      return decide({ do: name, key: el.dataset.key, label: el.dataset.label });
    default:
      return act(name, el);
  }
});

document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === 'k') {
    if (S.signedIn && S.view) {
      e.preventDefault();
      openPalette(S.view, ctx);
    }
    return;
  }
  if (e.key === 'Escape' && modalOpen()) {
    e.preventDefault();
    closeModal();
    return;
  }
  const t = e.target;
  if ((e.key === 'Enter' || e.key === ' ') && t instanceof Element && t.matches('[role=button],[role=link]') && !t.matches('button,a[href],input,select,textarea')) {
    e.preventDefault();
    t.click();
  }
});

// Alert settings: every switch and time box saves the whole settings object.
document.addEventListener('change', async (e) => {
  const el = e.target.closest?.('[data-set]');
  if (!el || !S.view) return;
  const next = JSON.parse(JSON.stringify(S.view.alerts.settings));
  const [group, key] = el.dataset.set.split('.');
  next[group][key] = el.type === 'checkbox' ? el.checked : el.value;
  try {
    const r = await api('/api/settings', next);
    S.view.alerts.settings = r.settings;
    toast('Saved');
  } catch (x) {
    toast(x.message, 'bad');
  }
  if (S.page === 'alerts') render();
});

// Clients page: the search box filters the list as you type.
document.addEventListener('input', (e) => {
  if (e.target.id !== 'cq') return;
  S.cq = e.target.value;
  redrawList(S.view, S);
});

// This device's own settings (the wall view), kept in the browser.
document.addEventListener('change', (e) => {
  const el = e.target.closest?.('[data-dev]');
  if (!el) return;
  device.set(el.dataset.dev, el.checked);
  toast('Saved on this device');
});

// Password change.
document.addEventListener('submit', async (e) => {
  if (e.target.id !== 'pwForm') return;
  e.preventDefault();
  const f = e.target;
  const err = $('#pwErr');
  const submit = f.querySelector('button[type=submit]');
  err.textContent = '';
  const current = f.elements.current.value;
  const next = f.elements.next.value;
  if (next.length < 12) return void (err.textContent = 'Use at least 12 characters.');
  if (next !== f.elements.confirm.value) return void (err.textContent = "The new passwords don't match.");
  if (next === current) return void (err.textContent = 'Pick a password you have not used here.');
  submit.disabled = true;
  try {
    await api('/api/password', { current, next });
    f.reset();
    toast('Password changed. Other sessions were signed out.');
    load();
  } catch (x) {
    err.textContent = x.message;
  } finally {
    submit.disabled = false;
  }
});

window.addEventListener('hashchange', route);
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) poll();
});
// The slow poll is the fallback for when the live stream is down; while it is up, the stream says when to refresh.
setInterval(() => {
  if (!live.fresh()) poll();
}, POLL_MS);

let resizeTimer = 0;
window.addEventListener('resize', () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => {
    if (S.view) pages[S.page].draw?.(S.view, S);
  }, 150);
});

// ---------------- boot ----------------
watchIdle(() => S);
stars();
hydrateIcons();
recheck();
