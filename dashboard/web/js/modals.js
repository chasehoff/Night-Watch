// Dialogs and the Ctrl K palette. Every modal gets the current view and a small context from app.js:
// { decide(body), reload(), go(hash, flashKey?), registerPasskey(name), api, S }.
import { $, $$, h, ic, plural, fmtNum, fmtAgo, fmtDateTime, api, toast } from './util.js';
import { feed, RISKY, CTR_STATE } from './pages.js';

const DEVICE_ICONS = ['smartphone', 'tablet', 'laptop', 'monitor', 'tv', 'speaker', 'gamepad-2', 'printer', 'cctv', 'router', 'watch', 'lightbulb', 'plug', 'server', 'house', 'car', 'circle-help'];
const ICON_NAMES = { smartphone: 'Phone', tablet: 'Tablet', laptop: 'Laptop', monitor: 'Computer', tv: 'TV', speaker: 'Speaker', 'gamepad-2': 'Console', printer: 'Printer', cctv: 'Camera', router: 'Router', watch: 'Watch', lightbulb: 'Light', plug: 'Smart plug', server: 'Server', house: 'Smart home', car: 'Car', 'circle-help': 'Other' };

// ---------------- base modal ----------------
let current = null;
function mount(inner, { label = 'Dialog' } = {}) {
  closeModal();
  const back = document.createElement('div');
  back.className = 'modal-back';
  back.innerHTML = String(inner);
  back.addEventListener('mousedown', (e) => {
    if (e.target === back) closeModal();
  });
  back.addEventListener('keydown', (e) => {
    if (e.key !== 'Tab') return;
    const f = $$('button:not([disabled]),input:not([disabled]):not([type=hidden]),a[href],[tabindex="0"]', back).filter((x) => x.offsetParent !== null);
    if (!f.length) return;
    const first = f[0];
    const last = f[f.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  });
  back.firstElementChild?.setAttribute('aria-label', label);
  $('#modalRoot').appendChild(back);
  current = { el: back, prev: document.activeElement };
  return back;
}
export function closeModal() {
  if (!current) return;
  const { el, prev } = current;
  current = null;
  el.remove();
  if (prev && document.contains(prev)) prev.focus?.({ preventScroll: true });
}
export const modalOpen = () => Boolean(current);

export function openModal({ title, icon, body, foot = '', wide = false, onMount }) {
  const back = mount(
    h`<div class="modal${wide ? ' wide' : ''}" role="dialog" aria-modal="true">
      <header>${icon ? ic(icon, 'width:18px;height:18px;color:var(--text-2)') : ''}<h3>${title}</h3><button type="button" class="iconbtn" data-act="modal-close" aria-label="Close">${ic('x')}</button></header>
      <div class="body">${body}</div>
      ${foot ? h`<footer>${foot}</footer>` : ''}
    </div>`,
    { label: title },
  );
  onMount?.(back);
  const first = back.querySelector('[autofocus]') ?? back.querySelector('.body input:not([type=checkbox]):not([type=hidden])') ?? back.querySelector('footer .btn.primary') ?? back.querySelector('header .iconbtn');
  first?.focus();
  return back;
}
const btn = (label, { cls = '', act = '', id = '', attrs = '' } = {}) => h`<button type="button" class="btn${cls ? ` ${cls}` : ''}"${act ? h` data-act="${act}"` : ''}${id ? h` id="${id}"` : ''}${attrs ? attrs : ''}>${label}</button>`;
const cancel = (label = 'Cancel') => btn(label, { cls: 'ghost', act: 'modal-close' });
const codebox = (text) => h`<div class="codebox">${text}<button type="button" class="iconbtn" data-act="copy" data-copy="${text}" aria-label="Copy">${ic('copy')}</button></div>`;
async function busy(button, fn) {
  if (button.disabled) return;
  button.disabled = true;
  try {
    await fn();
  } finally {
    if (document.contains(button)) button.disabled = false;
  }
}

// ---------------- the modals ----------------
const unexpected = (v) => v.security.ports.filter((p) => p.cls === 'bypass' || p.cls === 'open');
const portLabel = (p) => `${p.port}/${p.proto} ${p.what}`;

function fixPorts(v) {
  const ports = unexpected(v);
  const fwOff = ports.some((p) => p.cls === 'open');
  openModal({
    title: 'Close the ports Docker opened',
    icon: 'shield-alert',
    body: h`<p>${fwOff ? h`UFW is off, so <b>everything listening on a public address answers the internet</b>.` : h`Docker writes its own rules into the kernel's NAT table, <b>ahead of UFW</b>. A port published as <span class="mono">8080:80</span> answers the whole internet even when UFW says deny.`}</p>
      <ol>
        <li><b>Web apps:</b> publish on loopback, like <span class="mono">127.0.0.1:8080:80</span>, and reach them through Nginx Proxy Manager or Coolify.</li>
        <li><b>Game servers and anything meant to be public:</b> use <b>Mark as expected</b> so Night Watch stops flagging them.</li>
        <li><b>To make UFW rules apply to Docker:</b> add them to the <span class="mono">DOCKER-USER</span> chain, or install <span class="mono">ufw-docker</span>.</li>
      </ol>
      ${ports.length
        ? h`<div class="portgroup">Open right now</div><div class="plist">${ports.map((p) => h`<div class="pitem"><span class="dot crit"></span><span class="mono" style="flex:none">${p.port}/${p.proto}</span><span class="muted" style="min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${p.what}${p.container ? ` · ${p.container.name}` : ''}</span><span class="r">${p.reachable === true ? h`<span class="badge b-crit">Answered from home</span>` : p.reachable === false ? h`<span class="badge b-mute">No answer from home</span>` : ''}</span></div>`)}</div>`
        : h`<p>Nothing is open that shouldn't be.</p>`}`,
    foot: h`${cancel('Close')}${ports.length ? btn('Mark some as expected', { cls: 'primary', act: 'modal', attrs: h` data-modal="ports"` }) : ''}`,
  });
}

function acceptPorts(v, ctx) {
  const ports = unexpected(v);
  const body = ports.length
    ? h`<p>Night Watch stops flagging the ports you tick. You can undo this under <b>Findings → Accepted</b>.</p>${ports.map((p) => h`<label class="checkrow"><input type="checkbox" checked value="${p.key}" data-label="${portLabel(p)}"><span class="mono">${p.port}/${p.proto}</span><span class="muted">${p.what}</span><span class="r muted mono" style="font-size:12px;max-width:40%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${p.container?.name ?? ''}</span></label>`)}`
    : h`<p>No unexpected ports right now.</p>`;
  openModal({
    title: 'Mark ports as expected',
    icon: 'circle-check',
    body,
    foot: h`${cancel()}${ports.length ? btn(`Mark ${ports.length} as expected`, { cls: 'primary', id: 'mSubmit' }) : ''}`,
    onMount(el) {
      const submit = $('#mSubmit', el);
      if (!submit) return;
      const sync = () => {
        const n = $$('input[type=checkbox]:checked', el).length;
        submit.textContent = n ? `Mark ${n} as expected` : 'Pick at least one';
        submit.disabled = !n;
      };
      el.addEventListener('change', sync);
      submit.addEventListener('click', () =>
        busy(submit, () => ctx.decide({ do: 'accept-ports', keys: $$('input[type=checkbox]:checked', el).map((i) => ({ key: i.value, label: i.dataset.label })) })),
      );
    },
  });
}

function packages(v) {
  const u = v.security.updates;
  const r = v.security.reboot;
  openModal({
    title: `${plural(u.total, 'update')} waiting`,
    icon: 'package',
    wide: true,
    body: h`<p>${u.security ? h`<b>${plural(u.security, 'security update')}</b> in this list. ` : ''}${u.unattendedEnabled ? 'Automatic security updates are on, so these usually install overnight.' : u.unattendedInstalled ? 'unattended-upgrades is installed but not switched on.' : 'Automatic security updates are not set up.'}${r?.required ? h` <b>A reboot is needed</b>${r.pkgs?.length ? ` for ${r.pkgs.slice(0, 4).join(', ')}${r.pkgs.length > 4 ? '…' : ''}` : ''}.` : ''}</p>
      ${u.packages.length
        ? h`<div class="table-wrap" style="max-height:42vh;overflow:auto"><table><thead><tr><th>Package</th><th>Installed</th><th>Available</th></tr></thead><tbody>${u.packages.map((p) => h`<tr><td class="mono">${p.name}</td><td class="mono muted">${p.from ?? '—'}</td><td class="mono">${p.to ?? '—'}</td></tr>`)}</tbody></table></div>`
        : ''}
      <div class="sect-h" style="margin-top:18px">Install them now</div>
      ${codebox('sudo apt update && sudo apt upgrade')}
      ${u.unattendedEnabled ? '' : h`<div class="sect-h">Turn on automatic security updates</div>${codebox('sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades')}`}
      ${r?.required ? h`<div class="sect-h">Then reboot when it suits you</div>${codebox('sudo reboot')}` : ''}`,
    foot: cancel('Close'),
  });
}

function keys(v, ctx) {
  const accounts = v.security.accounts.filter((a) => a.keys.length);
  const total = accounts.reduce((n, a) => n + a.keys.length, 0);
  openModal({
    title: 'SSH keys on the dedi',
    icon: 'key-round',
    wide: true,
    body: h`<p>Each key can sign in as its account. Tick the ones you recognise. <b>Unticked keys stay flagged</b> until you remove them from <span class="mono">authorized_keys</span>.</p>
      ${accounts.length
        ? accounts.map((a) => h`<div class="sect-h">${a.user}${a.uid === 0 && a.user !== 'root' ? ' · uid 0, same power as root' : ''}</div>${a.keys.map((k) => h`<label class="checkrow"><input type="checkbox" value="${k.id}"${k.confirmed !== false ? ' checked' : ''}><span style="min-width:0"><span>${k.comment || 'No comment'}</span> ${k.confirmed === false ? h`<span class="badge b-violet">New</span>` : ''}${k.restricted ? h` <span class="badge b-mute">Restricted</span>` : ''}<div class="mono muted" style="font-size:11.5px;overflow-wrap:anywhere">${k.type} ${k.fingerprint}</div></span></label>`)}`)
        : h`<p>No keys found.</p>`}`,
    foot: h`${cancel()}${total ? btn('Trust the ticked keys', { cls: 'primary', id: 'mSubmit' }) : ''}`,
    onMount(el) {
      const submit = $('#mSubmit', el);
      submit?.addEventListener('click', () => busy(submit, () => ctx.decide({ do: 'confirm-keys', value: $$('input[type=checkbox]:checked', el).map((i) => i.value) })));
    },
  });
}

function logs(v, id) {
  const c = v.dedi.containers.find((x) => x.id === id);
  if (!c) return toast('That container is gone.', 'bad');
  const st = CTR_STATE[c.state];
  openModal({
    title: c.name,
    icon: 'box',
    wide: true,
    body: h`<dl class="kv" style="margin-bottom:16px">
        <dt>State</dt><dd>${st?.label ?? c.state}${c.state === 'u' && c.unhealthySince ? ` since ${fmtAgo(c.unhealthySince, v.now)}` : ''}</dd>
        <dt>Image</dt><dd class="mono">${c.image}</dd>
        ${c.project ? h`<dt>Project</dt><dd>${c.project}</dd>` : ''}
        <dt>Started</dt><dd>${c.startedAt ? `${fmtDateTime(c.startedAt)} · ${fmtAgo(c.startedAt, v.now)}` : '—'}</dd>
        <dt>Restarts</dt><dd>${fmtNum(c.restartCount)}${c.restartsRecent ? ' · restarted again since the last check' : ''}${c.exitCode ? ` · last exit code ${c.exitCode}` : ''}</dd>
        ${c.ports?.length ? h`<dt>Ports</dt><dd class="mono">${c.ports.map((p) => `${p.ip}:${p.port}/${p.proto}`).join(', ')}</dd>` : ''}
        ${c.healthOutput ? h`<dt>Health check</dt><dd class="mono" style="font-size:12px">${c.healthOutput}</dd>` : ''}
      </dl>
      ${c.logs?.length ? h`<div class="sect-h">Last ${plural(c.logs.length, 'line')}</div><pre class="logs">${c.logs.join('\n')}</pre>` : h`<p class="muted">No logs captured. Night Watch keeps the last lines only for containers that are restarting or unhealthy.</p>`}
      <div class="sect-h">More on the dedi</div>${codebox(`docker logs --tail 100 ${c.name}`)}`,
    foot: cancel('Close'),
  });
}

function nameDevice(v, ctx, mac) {
  const d = v.home.devices.find((x) => x.mac === mac);
  if (!d) return toast('That device is no longer in the list.', 'bad');
  let icon = d.icon && DEVICE_ICONS.includes(d.icon) ? d.icon : 'circle-help';
  const special = d.router || d.self;
  const ports = d.ports.map((p) => (RISKY[p] ? `${p} ${RISKY[p]}` : String(p))).join(', ');
  openModal({
    title: d.named ? `Rename ${d.name}` : 'Name this device',
    icon: d.icon ?? 'circle-help',
    body: h`<form class="form" id="devForm">
        <label class="field">Name<input class="input" name="name" maxlength="40" value="${d.name ?? ''}" placeholder="${d.hostname ?? 'Living room TV'}" required autocomplete="off"></label>
        <div class="field">Kind<div class="iconpick" role="radiogroup" aria-label="Kind">${DEVICE_ICONS.map((n) => h`<button type="button" role="radio" aria-checked="${n === icon}" class="${n === icon ? 'on' : ''}" data-icon="${n}" title="${ICON_NAMES[n]}" aria-label="${ICON_NAMES[n]}">${ic(n)}</button>`)}</div></div>
        <div class="err" id="devErr" role="alert"></div>
      </form>
      <dl class="kv">
        <dt>IP</dt><dd class="mono">${d.ip ?? '—'}</dd>
        <dt>MAC</dt><dd class="mono">${d.mac}${d.privateMac ? h` <span class="muted" style="font-family:Geist,sans-serif">· private address, usually a phone or laptop</span>` : ''}</dd>
        ${d.hostname ? h`<dt>Hostname</dt><dd class="mono">${d.hostname}</dd>` : ''}
        <dt>Open ports</dt><dd>${ports || 'none found'}</dd>
        <dt>First seen</dt><dd>${d.firstSeen ? fmtDateTime(d.firstSeen) : '—'}</dd>
        <dt>Last seen</dt><dd>${d.online ? 'Online now' : fmtAgo(d.lastSeen, v.now)}</dd>
      </dl>`,
    foot: h`${special ? '' : h`${btn('Forget', { cls: 'danger', id: 'devForget', attrs: h` style="margin-right:auto"` })}${d.notMine ? '' : btn('Not mine', { id: 'devNotMine' })}`}${cancel()}${btn('Save', { cls: 'primary', id: 'devSave' })}`,
    onMount(el) {
      const form = $('#devForm', el);
      const save = $('#devSave', el);
      el.addEventListener('click', (e) => {
        const b = e.target.closest('.iconpick button');
        if (!b) return;
        icon = b.dataset.icon;
        for (const x of $$('.iconpick button', el)) {
          x.classList.toggle('on', x === b);
          x.setAttribute('aria-checked', String(x === b));
        }
      });
      const doSave = () => {
        const name = form.elements.name.value.trim();
        if (!name) {
          $('#devErr', el).textContent = 'Give it a name.';
          form.elements.name.focus();
          return;
        }
        busy(save, () => ctx.decide({ do: 'name-device', mac, name, icon }));
      };
      form.addEventListener('submit', (e) => {
        e.preventDefault();
        doSave();
      });
      save.addEventListener('click', doSave);
      const nm = $('#devNotMine', el);
      nm?.addEventListener('click', () => busy(nm, () => ctx.decide({ do: 'not-mine', mac })));
      const fg = $('#devForget', el);
      fg?.addEventListener('click', () => {
        if (!fg.dataset.armed) {
          fg.dataset.armed = '1';
          fg.textContent = 'Click again to forget';
          return;
        }
        busy(fg, () => ctx.decide({ do: 'forget-device', mac }));
      });
      const input = form.elements.name;
      input.focus();
      input.select();
    },
  });
}

/** Clients page: put a Coolify project under a client, or hand it back to the automatic grouping. */
function assignProject(v, ctx, project) {
  const cl = v.clients;
  if (!cl) return undefined;
  const owner = cl.list.find((c) => c.projects.some((p) => p.name === project));
  const how = owner?.projects.find((p) => p.name === project)?.how ?? null;
  const ua = cl.unassigned.find((u) => u.project === project);
  if (!owner && !ua) return toast('That project is no longer on the dedi.', 'bad');
  const services = owner ? owner.services.filter((s) => s.project === project || (!s.project && s.name === project)) : [];
  const domains = ua ? ua.domains : owner.domains.filter((d) => d.to.length && services.some((s) => d.to.includes(s.svc))).map((d) => d.name);
  const value = how === 'you' ? owner.name : ua?.guess ?? owner?.name ?? '';
  openModal({
    title: owner ? `Move ${project}` : 'Which client is this for?',
    icon: 'tag',
    body: h`<form class="form" id="asgForm">
        <p>${owner ? h`Right now it sits under <b>${owner.name}</b>${how === 'you' ? ' because you put it there' : how === 'config' ? ', as listed in sites.json' : ', grouped automatically'}.` : h`Coolify named this project <span class="mono">${project}</span>${ua.guess ? h`. It looks like <b>${ua.guess}</b>` : ''}.`} Type an existing client to add it there, or a new name to make a client.</p>
        <label class="field">Client<input class="input" name="client" list="asgNames" maxlength="60" value="${value}" placeholder="Client name" required autocomplete="off"></label>
        <datalist id="asgNames">${cl.names.map((n) => h`<option value="${n}"></option>`)}</datalist>
        <div class="err" id="asgErr" role="alert"></div>
      </form>
      <dl class="kv">
        <dt>Project</dt><dd class="mono">${project}</dd>
        ${domains.length ? h`<dt>Domains</dt><dd>${domains.slice(0, 4).join(', ')}</dd>` : ''}
        ${services.length ? h`<dt>Services</dt><dd>${services.map((s) => s.svc).slice(0, 6).join(', ')}</dd>` : ua ? h`<dt>Services</dt><dd>${plural(ua.services, 'container')}</dd>` : ''}
      </dl>`,
    foot: h`${how === 'you' ? btn('Back to automatic', { id: 'asgAuto', attrs: h` style="margin-right:auto"` }) : ''}${cancel()}${btn('Save', { cls: 'primary', id: 'asgSave' })}`,
    onMount(el) {
      const form = $('#asgForm', el);
      const save = $('#asgSave', el);
      const doSave = () => {
        const client = form.elements.client.value.trim().replace(/\s+/g, ' ');
        if (!client) {
          $('#asgErr', el).textContent = 'Type a client name.';
          form.elements.client.focus();
          return;
        }
        busy(save, () => ctx.decide({ do: 'assign-project', project, client }));
      };
      form.addEventListener('submit', (e) => {
        e.preventDefault();
        doSave();
      });
      save.addEventListener('click', doSave);
      const auto = $('#asgAuto', el);
      auto?.addEventListener('click', () => busy(auto, () => ctx.decide({ do: 'assign-project', project, client: '' })));
      form.elements.client.focus();
      form.elements.client.select();
    },
  });
  return undefined;
}

function events(v) {
  openModal({ title: 'All events', icon: 'history', wide: true, body: feed(v.activity, v.now), foot: cancel('Close') });
}

function probeToken(v, ctx) {
  const had = Boolean(v.account?.probeTokenAt);
  openModal({
    title: 'Home probe token',
    icon: 'house-wifi',
    body: h`<p>The probe is a small script for a Windows PC at home. It maps your Wi-Fi, checks devices for risky open ports, and scans the dedi from outside. It signs in with a token instead of your password.</p>
      ${had ? h`<p><b>Making a new token stops the old one.</b> The probe stops reporting until you give it the new token.</p>` : ''}`,
    foot: h`${cancel()}${btn(had ? 'Make a new token' : 'Make a token', { cls: 'primary', id: 'mSubmit' })}`,
    onMount(el) {
      const submit = $('#mSubmit', el);
      submit.addEventListener('click', () =>
        busy(submit, async () => {
          let r;
          try {
            r = await api('/api/probe-token', {});
          } catch (e) {
            toast(e.message, 'bad');
            return;
          }
          const origin = location.origin;
          $('.body', el).innerHTML = String(h`<p><b>Copy the token now.</b> It is shown once and never stored in readable form.</p>
            ${codebox(r.token)}
            <div class="sect-h" style="margin-top:18px">On the home PC</div>
            <p>Open PowerShell in your Night-Watch folder and run the line below. It asks for the token, then runs in the background whenever you sign in to Windows.</p>
            ${codebox(`.\\dashboard\\probe\\install-probe.ps1 -Server ${origin}`)}`);
          $('footer', el).innerHTML = String(btn('Done', { cls: 'primary', act: 'modal-close' }));
          $('footer .btn', el).focus();
          ctx.reload();
        }),
      );
    },
  });
}

function guessDeviceName() {
  const ua = navigator.userAgent;
  if (/iPhone/.test(ua)) return 'iPhone';
  if (/iPad/.test(ua)) return 'iPad';
  if (/Android/.test(ua)) return 'Android phone';
  if (/Macintosh/.test(ua)) return 'Mac';
  if (/Windows/.test(ua)) return 'Windows Hello';
  if (/CrOS/.test(ua)) return 'Chromebook';
  return 'Passkey';
}
function addPasskey(v, ctx) {
  openModal({
    title: 'Add a passkey',
    icon: 'fingerprint-pattern',
    body: h`<p>Your device asks for your fingerprint, face or PIN. After that you can sign in without typing the password.</p>
      <form class="form" id="pkForm"><label class="field">Name it so you know which device it is<input class="input" name="name" maxlength="40" value="${guessDeviceName()}" required autocomplete="off"></label><div class="err" id="pkErr" role="alert"></div></form>`,
    foot: h`${cancel()}${btn('Continue', { cls: 'primary', id: 'mSubmit' })}`,
    onMount(el) {
      const form = $('#pkForm', el);
      const submit = $('#mSubmit', el);
      const go = () =>
        busy(submit, async () => {
          $('#pkErr', el).textContent = '';
          try {
            await ctx.registerPasskey(form.elements.name.value.trim() || 'Passkey');
            closeModal();
            toast('Passkey added');
            ctx.reload();
          } catch (e) {
            $('#pkErr', el).textContent = e?.name === 'NotAllowedError' ? 'Cancelled or timed out. Try again when ready.' : e?.name === 'InvalidStateError' ? 'This device already has a passkey for Night Watch.' : e.message;
          }
        });
      form.addEventListener('submit', (e) => {
        e.preventDefault();
        go();
      });
      submit.addEventListener('click', go);
    },
  });
}

function deletePasskey(v, ctx, id) {
  const k = (v.account?.passkeys ?? []).find((x) => x.id === id);
  if (!k) return;
  const last = v.account.passkeys.length === 1;
  openModal({
    title: `Remove “${k.name}”?`,
    icon: 'trash-2',
    body: h`<p>You won't be able to sign in with this passkey any more.${last ? ' It is your only one, so you will sign in with your password.' : ''}</p><p class="muted">The passkey also stays saved on the device until you delete it there.</p>`,
    foot: h`${cancel()}${btn('Remove', { cls: 'danger', id: 'mSubmit' })}`,
    onMount(el) {
      const submit = $('#mSubmit', el);
      submit.addEventListener('click', () =>
        busy(submit, async () => {
          try {
            await api('/api/passkey/delete', { id });
            closeModal();
            toast('Passkey removed');
            ctx.reload();
          } catch (e) {
            toast(e.message, 'bad');
          }
        }),
      );
    },
  });
}

/** Open a modal by name. Names with an argument use "kind:arg" (the arg may contain colons, as a MAC does). */
export function showModal(name, v, ctx) {
  if (!v) return;
  const i = name.indexOf(':');
  const kind = i < 0 ? name : name.slice(0, i);
  const arg = i < 0 ? null : name.slice(i + 1);
  switch (kind) {
    case 'fix-ports':
      return fixPorts(v);
    case 'ports':
      return acceptPorts(v, ctx);
    case 'packages':
      return packages(v);
    case 'keys':
      return keys(v, ctx);
    case 'logs':
      return logs(v, arg);
    case 'name-device':
      return nameDevice(v, ctx, arg);
    case 'assign':
      return assignProject(v, ctx, arg);
    case 'events':
      return events(v);
    case 'probe-token':
      return probeToken(v, ctx);
    case 'add-passkey':
      return addPasskey(v, ctx);
    case 'passkey-del':
      return deletePasskey(v, ctx, arg);
    default:
      return toast(`Unknown dialog: ${kind}`, 'bad');
  }
}

// ---------------- Ctrl K palette ----------------
const PORT_SHORT = { bypass: 'open past UFW', open: 'open, UFW off', allowed: 'allowed', pinned: 'pinned', accepted: 'accepted', blocked: 'blocked by UFW' };
const PORT_SHORT_DOCKER_USER = { allowed: 'allowed by DOCKER-USER', blocked: 'blocked by DOCKER-USER' };
function paletteItems(v, ctx) {
  const go = (hash) => () => ctx.go(hash);
  const items = [];
  const add = (group, icon, label, sub, run, extra = '') => items.push({ group, icon, label, sub, run, hay: `${label} ${sub} ${group} ${extra}`.toLowerCase() });
  add('Pages', 'layout-dashboard', 'Overview', '', go('#overview'));
  add('Pages', 'activity', 'Live', 'what is happening right now', go('#live'), 'stream events realtime');
  if (v.clients) add('Pages', 'users', 'Clients', `${v.clients.kpis.clients} clients · ${v.clients.kpis.domains} domains`, go('#clients'), 'projects coolify domains renewals');
  add('Pages', 'house-wifi', 'Home network', 'map', go('#overview/home'));
  add('Pages', 'server', 'Dedi', 'resources, network, containers', go('#overview/dedi'));
  add('Pages', 'globe', 'Client sites', '', go('#overview/sites'));
  add('Pages', 'shield-half', 'Security', v.counts.security ? `${v.counts.security} open` : '', go('#security'), 'findings checks ports');
  add('Pages', 'router', 'Home devices', `${v.home.devices.length} known`, go('#security/devices'));
  add('Pages', 'bell-ring', 'Alerts', 'push, quiet hours', go('#alerts'), 'notifications ntfy');
  add('Pages', 'settings-2', 'Settings', 'password, passkeys, probe', go('#settings'));
  for (const c of v.clients?.list ?? [])
    add('Clients', c.icon ?? 'users', c.name, [c.reasons[0]?.text, c.domains[0]?.name].filter(Boolean).join(' · ') || plural(c.services.length, 'service'), go(`#clients/${c.slug}`), `${c.domains.map((d) => d.name).join(' ')} ${c.projects.map((p) => p.name).join(' ')}`);
  for (const f of v.findings) add('Findings', f.icon, f.title, `${f.badge} · ${f.scope}`, () => ctx.go('#security', f.key), f.detail);
  for (const d of v.home.devices) add('Devices', d.icon, d.name ?? d.hostname ?? 'Unknown device', `${d.ip ?? ''} · ${d.online ? 'online' : 'offline'}`, () => showModal(`name-device:${d.mac}`, v, ctx), `${d.mac} ${d.hostname ?? ''} ${d.ports.join(' ')}`);
  for (const c of v.dedi.containers) add('Containers', 'box', c.name, `${CTR_STATE[c.state]?.label ?? c.state}${c.project ? ` · ${c.project}` : ''}`, () => showModal(`logs:${c.id}`, v, ctx), `${c.image} ${(c.ports ?? []).map((p) => p.port).join(' ')}`);
  for (const p of v.security.ports) add('Ports', p.cls === 'bypass' || p.cls === 'open' ? 'circle-alert' : 'ethernet-port', `${p.port}/${p.proto} ${p.what}`, (p.by === 'docker-user' && PORT_SHORT_DOCKER_USER[p.cls]) || PORT_SHORT[p.cls] || p.cls, go('#security'), p.container?.name ?? '');
  for (const s of v.sites.rows) add('Sites', 'globe', s.name, s.down ? 'down' : s.url, go('#overview/sites'), s.url);
  add('Actions', 'scan-line', 'Run a security scan now', '', () => ctx.act('scan'), 'scan');
  if (v.push?.configured) add('Actions', 'send', 'Send a test push', '', () => ctx.act('test-push'), 'notification');
  add('Actions', 'key-round', 'Make a home probe token', '', () => showModal('probe-token', v, ctx), 'probe install');
  if (window.PublicKeyCredential) add('Actions', 'fingerprint-pattern', 'Add a passkey', '', () => showModal('add-passkey', v, ctx), 'webauthn');
  add('Actions', 'log-out', 'Sign out', '', () => ctx.act('logout'), 'logout');
  return items;
}
const GROUP_ORDER = ['Pages', 'Clients', 'Findings', 'Devices', 'Containers', 'Ports', 'Sites', 'Actions'];

export function openPalette(v, ctx) {
  if (!v) return;
  const all = paletteItems(v, ctx);
  const back = mount(
    h`<div class="palette" role="dialog" aria-modal="true">
      <div class="q">${ic('search')}<input id="palQ" placeholder="Search clients, devices, ports, containers, findings…" autocomplete="off" spellcheck="false" role="combobox" aria-expanded="true" aria-controls="palRes" aria-autocomplete="list"><kbd>Esc</kbd></div>
      <div class="res" id="palRes" role="listbox"></div>
    </div>`,
    { label: 'Search' },
  );
  const input = $('#palQ', back);
  const res = $('#palRes', back);
  let shown = [];
  let active = 0;
  const paint = () => {
    $$('.it', res).forEach((el, i) => {
      el.classList.toggle('on', i === active);
      el.setAttribute('aria-selected', String(i === active));
    });
    const on = $$('.it', res)[active];
    if (on) {
      on.scrollIntoView({ block: 'nearest' });
      input.setAttribute('aria-activedescendant', on.id);
    }
  };
  const update = () => {
    const tokens = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    const per = tokens.length ? 8 : 4;
    const groups = new Map();
    for (const it of all) {
      if (tokens.length && !tokens.every((t) => it.hay.includes(t))) continue;
      if (!tokens.length && !['Pages', 'Findings', 'Actions'].includes(it.group)) continue;
      const g = groups.get(it.group) ?? [];
      if (g.length < (it.group === 'Pages' && !tokens.length ? 8 : per)) g.push(it);
      groups.set(it.group, g);
    }
    shown = GROUP_ORDER.flatMap((g) => groups.get(g) ?? []);
    active = 0;
    let n = 0;
    res.innerHTML = shown.length
      ? String(h`${GROUP_ORDER.filter((g) => groups.get(g)?.length).map((g) => h`<div class="grp">${g.toUpperCase()}</div>${groups.get(g).map((it) => h`<div class="it" role="option" id="pal-${n}" data-i="${n++}">${ic(it.icon)}<span>${it.label}</span>${it.sub ? h`<span class="s">${it.sub}</span>` : ''}</div>`)}`)}`)
      : String(h`<div class="none">Nothing matches “${input.value}”</div>`);
    paint();
  };
  const run = (i) => {
    const it = shown[i];
    if (!it) return;
    closeModal();
    it.run();
  };
  input.addEventListener('input', update);
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (!shown.length) return;
      active = (active + (e.key === 'ArrowDown' ? 1 : -1) + shown.length) % shown.length;
      paint();
    } else if (e.key === 'Enter') {
      e.preventDefault();
      run(active);
    } else if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      closeModal();
    }
  });
  res.addEventListener('mousemove', (e) => {
    const it = e.target.closest('.it');
    if (it && +it.dataset.i !== active) {
      active = +it.dataset.i;
      paint();
    }
  });
  res.addEventListener('click', (e) => {
    const it = e.target.closest('.it');
    if (it) run(+it.dataset.i);
  });
  update();
  input.focus();
}
