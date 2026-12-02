// Pure: facts (collector snapshot, home probe, device registry) + the user's decisions -> findings and checks.
// Used by the web server for display and by the collector for push alerts, so both always agree.
import { isWildcardOrPublic, isPrivateIp } from './parse.mjs';
import { dockerUserVerdict, cidrContains } from './dockeruser.mjs';
import { nameClashes } from './netnames.mjs';

export const SEV_ORDER = { crit: 0, serious: 1, warn: 2, confirm: 3, info: 4 };
const SEV_LABEL = { crit: 'Critical', serious: 'Serious', warn: 'Warning', confirm: 'Confirm', info: 'Info' };

export const EMPTY_DECISIONS = {
  accepted: {},
  accounts: null,
  keys: null,
  devicesConfirmedAt: null,
  dnsBaseline: null,
  gatewayMac: null,
};

export const RISKY_LAN_PORTS = { 21: 'FTP', 23: 'Telnet', 2323: 'Telnet', 445: 'File sharing (SMB)', 3389: 'Remote Desktop', 5900: 'VNC', 1883: 'MQTT', 7547: 'TR-069' };
const WELL_KNOWN = { 22: 'SSH', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 443: 'HTTPS', 3306: 'MySQL', 5432: 'PostgreSQL', 6379: 'Redis', 8080: 'HTTP alt', 25565: 'Minecraft', 27017: 'MongoDB' };

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const list = (xs, max = 4) => (xs.length <= max ? xs.join(', ') : `${xs.slice(0, max).join(', ')} and ${xs.length - max} more`);
const ACCEPTING_ROOT = new Set(['no', 'prohibit-password', 'without-password', 'forced-commands-only']);
export const keyId = (user, fp) => `${user} ${fp}`;

/** Every port the dedi exposes past its own address, classified against UFW and the user's decisions. */
export function exposure(snap, decisions = EMPTY_DECISIONS, probe = null) {
  const sec = snap?.security ?? {};
  const fw = sec.firewall ?? {};
  const allow = new Set(fw.allow ?? []);
  const containers = snap?.docker?.containers ?? [];
  const byPort = new Map();

  const add = (proto, port, { addr, proc, container, to }) => {
    const k = `${proto}/${port}`;
    const cur = byPort.get(k) ?? { proto, port, addrs: new Set(), proc: null, container: null, to: null };
    if (addr) cur.addrs.add(addr);
    cur.proc ??= proc ?? null;
    cur.container ??= container ?? null;
    cur.to ??= to ?? null;
    byPort.set(k, cur);
  };
  for (const s of sec.listening ?? []) if (isWildcardOrPublic(s.addr)) add(s.proto, s.port, { addr: s.addr, proc: s.proc });
  for (const c of containers) {
    if (c.state === 'e') continue;
    for (const p of c.ports ?? []) if (isWildcardOrPublic(p.ip)) add(p.proto, p.port, { addr: p.ip, proc: 'docker-proxy', container: c, to: p.to });
  }

  const scan = probe?.dediScan;
  const out = [];
  for (const e of byPort.values()) {
    const docker = e.proc === 'docker-proxy' || Boolean(e.container);
    const wildcard = [...e.addrs].some((a) => a === '0.0.0.0' || a === '::' || a === '*');
    const allowed = fw.active ? allow.has(`${e.port}/${e.proto}`) : true;
    const acceptedKey = `port:${e.proto}:${e.port}`;
    // Docker traffic skips UFW but not DOCKER-USER: rules there decide before anything below.
    const du = docker ? dockerUserVerdict(fw.dockerUser, { proto: e.proto, port: e.port, to: e.to, addrs: [...e.addrs], containerIps: e.container?.ips ?? [] }) : null;
    // A scan from home says nothing about the internet when home is one of the sources let through.
    const homeExempt = Boolean(probe?.publicIp && du?.only.some((c) => cidrContains(c, probe.publicIp) === true));
    let cls;
    if (du?.verdict === 'drop') cls = 'blocked';
    else if (du?.verdict === 'allow') cls = 'allowed';
    else if (!fw.active) cls = decisions.accepted?.[acceptedKey] ? 'accepted' : 'open';
    else if (allowed) cls = 'allowed';
    else if (!docker) cls = 'blocked'; // UFW drops it
    else if (decisions.accepted?.[acceptedKey]) cls = 'accepted';
    else if (!wildcard) cls = 'pinned'; // published on one public IP on purpose
    else cls = 'bypass';
    const c = e.container;
    out.push({
      proto: e.proto,
      port: e.port,
      cls,
      docker,
      what: c ? c.label : WELL_KNOWN[e.port] ?? e.proc ?? 'unknown',
      container: c ? { name: c.name, state: c.state } : null,
      reachable: scan && e.proto === 'tcp' && !homeExempt ? (scan.open?.includes(e.port) ? true : scan.closed?.includes(e.port) ? false : null) : null,
      key: acceptedKey,
      // Which firewall decided: 'docker-user' for a DOCKER-USER rule, else UFW (or nothing, for bypass/open).
      by: du?.verdict ? 'docker-user' : null,
      // Sources a DOCKER-USER rule still lets in, like an admin's home IP.
      only: du?.only ?? [],
    });
  }
  out.sort((a, b) => a.port - b.port || a.proto.localeCompare(b.proto));
  return out;
}

const deviceName = (d) => d?.name || (d?.router ? 'Router' : d?.self ? 'This PC (probe)' : null);

/** Is this device one the user knows about? */
export function deviceKnown(d, decisions) {
  if (d.name || d.self || d.router) return true;
  if (decisions.accepted?.[`dev:${d.mac}`]) return true;
  return decisions.devicesConfirmedAt != null && d.firstSeen <= decisions.devicesConfirmedAt;
}

/**
 * @param snap       collector snapshot (may be null before the first run)
 * @param probe      latest home probe report with receivedAt and publicIp (may be null)
 * @param devices    device registry { mac: device }
 * @param decisions  the user's decisions
 */
export function computeFindings({ snap, probe = null, devices = {}, decisions = EMPTY_DECISIONS, now = Date.now() }) {
  decisions = { ...EMPTY_DECISIONS, ...decisions, accepted: decisions?.accepted ?? {} };
  const F = [];
  const checks = [];
  const acc = decisions.accepted;
  const sec = snap?.security ?? {};
  const add = (f) => F.push({ area: 'security', actions: [], ...f, badge: f.badge ?? SEV_LABEL[f.sev] });
  const check = (label, state, detail = null) => checks.push({ label, state, detail });

  // ---------------- Dedi: freshness ----------------
  if (snap && now - snap.t > 5 * 60_000) {
    add({ key: 'collector:stale', sev: 'crit', area: 'health', scope: 'Dedi', icon: 'clock-alert', title: "The dedi hasn't reported in a while", detail: 'The collector runs every minute. Check the nightwatch-collect timer on the server.', ago: { t: snap.t, prefix: 'last report' }, noAlert: true });
  }

  // ---------------- Dedi: firewall and exposure ----------------
  const fw = sec.firewall;
  const ports = snap ? exposure(snap, decisions, probe) : [];
  if (fw) {
    if (!fw.installed || !fw.active) {
      if (!acc['fw:off']) add({ key: 'fw:off', sev: 'crit', scope: 'Dedi', icon: 'brick-wall-fire', title: 'The firewall is off', detail: 'UFW is not active, so every listening port answers from the internet.', actions: [{ do: 'accept', key: 'fw:off', label: 'I use another firewall' }] });
      check('UFW active, default deny', 'crit');
    } else {
      check('UFW active, default deny', fw.defaultIncoming === 'deny' ? 'pass' : 'warn', fw.defaultIncoming !== 'deny' ? `default ${fw.defaultIncoming} for incoming` : null);
    }
  }
  const bypass = ports.filter((p) => p.cls === 'bypass' || p.cls === 'open');
  if (snap) {
    if (bypass.length) {
      const verified = bypass.filter((p) => p.reachable === true);
      const closed = bypass.filter((p) => p.reachable === false);
      const portList = bypass.map((p) => (p.proto === 'udp' ? `${p.port}/udp` : String(p.port)));
      const names = bypass.filter((p) => /coolify/i.test(p.what)).map((p) => `${p.port} is ${p.what}`);
      add({
        key: 'ports:bypass',
        alertKeys: bypass.map((p) => p.key),
        sev: closed.length === bypass.length ? 'warn' : 'crit',
        scope: 'Dedi',
        icon: 'door-open',
        title: fw?.active ? 'Docker ports bypass the firewall' : 'Ports open to the internet',
        short: fw?.active ? `${plural(bypass.length, 'Docker port')} open to the internet that UFW doesn't block` : `${plural(bypass.length, 'port')} open to the internet`,
        meta: portList.join(' · '),
        detail: fw?.active
          ? `Docker publishes on 0.0.0.0 and writes its own iptables rules ahead of UFW, so ${bypass.length === 1 ? 'this port answers' : `these ${bypass.length} ports answer`} from anywhere.${names.length ? ` ${names.join('; ')}.` : ''}`
          : 'With the firewall off, these ports answer from anywhere.',
        ago: probe?.dediScan?.t && verified.length ? { t: probe.dediScan.t, prefix: `${verified.length === bypass.length ? 'verified' : `${verified.length} verified`} from home` } : null,
        ports: bypass.map((p) => ({ port: p.port, proto: p.proto, what: p.what, key: p.key, reachable: p.reachable })),
        actions: [
          { do: 'modal', modal: 'fix-ports', label: 'How to fix' },
          { do: 'modal', modal: 'ports', label: 'Mark expected' },
        ],
      });
    }
    check('No Docker ports bypass the firewall', bypass.length ? 'crit' : 'pass');
  }

  // ---------------- Dedi: SSH config ----------------
  const sshd = sec.sshd;
  if (sshd) {
    const pwOff = sshd.passwordAuth === 'no' && sshd.kbdInteractive !== 'yes';
    if (!pwOff && !acc['ssh:password']) add({ key: 'ssh:password', sev: 'crit', scope: 'Dedi', icon: 'key-square', title: 'SSH accepts passwords', detail: 'Password login lets bots guess their way in. Set PasswordAuthentication no and KbdInteractiveAuthentication no in sshd_config.', actions: [{ do: 'accept', key: 'ssh:password', label: 'Keep it' }] });
    check('SSH password login off', pwOff ? 'pass' : 'crit');
    const rootOk = ACCEPTING_ROOT.has(sshd.permitRootLogin);
    if (!rootOk && !acc['ssh:root']) add({ key: 'ssh:root', sev: 'serious', scope: 'Dedi', icon: 'user-round-cog', title: 'Root can log in with a password', detail: `PermitRootLogin is "${sshd.permitRootLogin}". Use prohibit-password so root needs a key.`, actions: [{ do: 'accept', key: 'ssh:root', label: 'Keep it' }] });
    check('Root logs in with a key only', rootOk ? 'pass' : 'warn');
  }

  // ---------------- Dedi: accounts and keys ----------------
  const accounts = sec.accounts;
  if (accounts) {
    const describe = (a) => {
      const bits = [];
      if (a.uid === 0 && a.user !== 'root') bits.push('uid 0');
      const g = a.groups.filter((x) => ['sudo', 'docker', 'admin', 'wheel', 'root'].includes(x));
      if (g.length) bits.push(g.join(', '));
      if (a.shell !== 'bash') bits.push(`/bin/${a.shell}`);
      if (!a.homeExists) bits.push('no home folder');
      return bits.length ? `${a.user} (${bits.join(', ')})` : a.user;
    };
    if (decisions.accounts == null) {
      add({ key: 'accounts:confirm', sev: 'confirm', scope: 'Dedi', icon: 'user-search', title: `Confirm ${plural(accounts.length, 'account')} that can log in`, detail: `${list(accounts.map(describe), 6)}. Once confirmed, a new account alerts you.`, actions: [{ do: 'confirm-accounts', label: 'Confirm all' }] });
      check('Accounts confirmed', 'confirm');
    } else {
      const known = new Set(decisions.accounts);
      const fresh = accounts.filter((a) => !known.has(a.user));
      for (const a of fresh) add({ key: `acct:${a.user}`, sev: 'serious', scope: 'Dedi', icon: 'user-plus', title: `New account that can log in: ${a.user}`, detail: `${describe(a)} with ${plural(a.keys.length, 'SSH key')}. If you didn't add it, someone else may have.`, actions: [{ do: 'confirm-account', value: a.user, label: "It's mine" }] });
      check('Accounts confirmed', fresh.length ? 'warn' : 'pass');
    }
    const allKeys = accounts.flatMap((a) => a.keys.map((k) => ({ ...k, user: a.user })));
    if (decisions.keys == null) {
      const per = accounts.filter((a) => a.keys.length).map((a) => `${a.user} ${a.keys.length}`);
      const rootKey = accounts.some((a) => a.user === 'root' && a.keys.length) && sshd && ACCEPTING_ROOT.has(sshd.permitRootLogin) && sshd.permitRootLogin !== 'no';
      add({ key: 'keys:confirm', sev: 'confirm', scope: 'Dedi', icon: 'key-round', title: `Confirm ${plural(allKeys.length, 'SSH key')}`, detail: `${per.join(' · ') || 'No keys'}.${rootKey ? ' Root can log in with a key.' : ''} Adding or removing a key alerts you.`, actions: [{ do: 'modal', modal: 'keys', label: 'Review keys' }] });
      check('SSH keys confirmed', 'confirm');
    } else {
      const known = new Set(decisions.keys);
      const fresh = allKeys.filter((k) => !known.has(keyId(k.user, k.fingerprint)));
      for (const k of fresh) add({ key: `key:${k.user}:${k.fingerprint}`, sev: 'serious', scope: 'Dedi', icon: 'key-round', title: `New SSH key for ${k.user}`, detail: `${k.type} ${k.fingerprint}${k.comment ? ` "${k.comment}"` : ''}. Anyone holding this key can log in as ${k.user}.`, actions: [{ do: 'confirm-key', value: keyId(k.user, k.fingerprint), label: "It's mine" }] });
      check('SSH keys confirmed', fresh.length ? 'warn' : 'pass');
    }
  }

  // ---------------- Dedi: logins from new places ----------------
  const ssh = sec.ssh;
  if (ssh) {
    const known = new Set(ssh.knownIps ?? []);
    const containerIps = new Set((snap?.docker?.containers ?? []).flatMap((c) => c.ips ?? []));
    const home = probe?.publicIp;
    const fresh = new Map();
    for (const l of ssh.logins ?? []) {
      if (known.has(l.ip) || l.ip === home || containerIps.has(l.ip) || acc[`login:${l.ip}`]) continue;
      if (!fresh.has(l.ip)) fresh.set(l.ip, l);
    }
    for (const [ip, l] of fresh) add({ key: `login:${ip}`, sev: 'serious', scope: 'Dedi', icon: 'log-in', title: `SSH login from a new place: ${ip}`, detail: `${l.user} logged in with ${l.method === 'publickey' ? 'a key' : l.method}${l.fp ? ` (${l.fp})` : ''}. If this wasn't you, rotate the key and check the account.`, ago: { t: l.t, prefix: 'logged in' }, actions: [{ do: 'accept', key: `login:${ip}`, label: 'It was me' }] });
    check('Logins only from known places', fresh.size ? 'warn' : 'pass');
  }

  // ---------------- Dedi: listening sockets vs baseline ----------------
  const base = snap?.baseline?.sockets;
  if (base && sec.listening) {
    const baseSet = new Set(base);
    const seen = new Set();
    const fresh = [];
    for (const s of sec.listening) {
      if (!isWildcardOrPublic(s.addr) || s.proc === 'docker-proxy') continue;
      const id = `${s.proto}:${s.port}:${s.proc ?? '?'}`;
      if (seen.has(id) || baseSet.has(id) || acc[`sock:${id}`]) continue;
      seen.add(id);
      fresh.push({ ...s, id });
    }
    for (const s of fresh) add({ key: `sock:${s.id}`, sev: 'warn', scope: 'Dedi', icon: 'radio', title: `New program listening on ${s.proto.toUpperCase()} ${s.port}`, detail: `${s.proc ?? 'An unknown process'} on ${s.addr}. ${ports.find((p) => p.port === s.port && p.proto === s.proto)?.cls === 'allowed' ? 'UFW lets it through.' : 'UFW blocks it from outside for now.'}`, actions: [{ do: 'accept', key: `sock:${s.id}`, label: 'Expected' }] });
    check('Listening sockets match baseline', fresh.length ? 'warn' : 'pass');
  }

  // ---------------- Dedi: updates and reboot ----------------
  const up = sec.updates;
  if (up) {
    if (up.security > 0) {
      add({ key: 'apt:security', sev: 'warn', scope: 'Dedi', icon: 'package', title: `${plural(up.security, 'security update')} pending`, short: `${plural(up.security, 'security update')} waiting`, meta: `${up.total} in total · ${up.unattendedEnabled ? 'automatic updates are on' : "automatic updates aren't on"}`, detail: `${up.total} updates in total on ${snap.system?.info?.os ?? 'the dedi'}, kernel ${snap.system?.info?.kernel ?? '?'}. ${up.unattendedInstalled ? (up.unattendedEnabled ? 'unattended-upgrades is on.' : "unattended-upgrades is installed but not switched on.") : "unattended-upgrades isn't installed."}`, actions: [{ do: 'modal', modal: 'packages', label: 'See packages' }] });
    }
    check('Security updates installed', up.security > 0 ? 'warn' : 'pass');
    check('Automatic security updates on', up.unattendedEnabled ? 'pass' : 'warn');
  }
  if (sec.reboot) {
    if (sec.reboot.required) add({ key: 'reboot', sev: 'warn', scope: 'Dedi', icon: 'rotate-ccw', title: 'Reboot needed to finish updates', detail: sec.reboot.pkgs.length ? `For ${list(sec.reboot.pkgs, 5)}.` : 'Ubuntu flagged a pending reboot.', actions: [] });
    check('No reboot pending', sec.reboot.required ? 'warn' : 'pass');
  }

  // ---------------- Dedi: health (not security) ----------------
  for (const c of snap?.docker?.containers ?? []) {
    if (c.state === 'x') add({ key: `ctr:restart:${c.name}`, sev: 'serious', area: 'health', scope: 'Dedi', icon: 'refresh-ccw', title: `${c.label} keeps restarting`, short: `${c.name.length > 22 ? c.name.slice(0, 18) + '…' : c.name} keeps restarting`, meta: `Exits with code ${c.exitCode ?? '?'}, then Docker restarts it · ${plural(c.restartCount, 'restart')} so far`, detail: `${c.name} exits with code ${c.exitCode ?? '?'} and Docker starts it again.`, container: c.id, actions: [{ do: 'modal', modal: `logs:${c.id}`, label: 'Logs' }] });
    else if (c.state === 'u') add({ key: `ctr:unhealthy:${c.name}`, sev: 'warn', area: 'health', scope: 'Dedi', icon: 'heart-pulse', title: `${c.label} is unhealthy`, meta: c.healthOutput ? c.healthOutput.split('\n')[0].slice(0, 120) : 'Its health check is failing', detail: `${c.name} is running but its health check fails.`, ago: c.unhealthySince ? { t: c.unhealthySince, prefix: 'unhealthy since' } : null, container: c.id, actions: [{ do: 'modal', modal: `logs:${c.id}`, label: 'Logs' }] });
  }
  if (snap?.docker?.containers) {
    const bad = snap.docker.containers.filter((c) => c.state === 'x' || c.state === 'u').length;
    check('Containers healthy', bad ? 'warn' : 'pass', bad ? `${bad} not healthy` : null);

    // Shared-network name clashes: one client's "api" lookups can land on another client's container
    let open = 0;
    for (const x of nameClashes(snap.docker.containers)) {
      const key = `ctrname:${x.net}:${x.name}`;
      const down = x.atRisk.filter((a) => !a.ownUp);
      if (!down.length && acc[key]) continue;
      open++;
      const q = `"${x.name}"`;
      // Coolify installs itself as compose project "source"
      const others = [...new Set(x.holders.map((h) => (h.project === 'source' && h.name.startsWith('coolify') ? 'Coolify' : h.project ?? h.label)))];
      const who = x.atRisk.map((a) => a.label);
      const one = who.length === 1;
      const by = others.length < 2 ? others.join('') : `${others.slice(0, -1).join(', ')} and ${others.at(-1)}`;
      add({
        key,
        sev: down.length ? 'serious' : 'warn',
        scope: 'Dedi',
        icon: 'signpost',
        title: down.length ? `${q} on ${x.net} answers with another client's container` : `${q} is shared across clients on ${x.net}`,
        short: `${q} clashes across clients on ${x.net}`,
        meta: `Also answered by ${by}`,
        detail:
          (down.length ? `${list(down.map((a) => a.label), 6)} can't reach ${down.length === 1 ? 'its' : 'their'} own ${q} right now, so ${q} resolves to ${by}. ` : '') +
          `${list(who, 6)} ${one ? 'sits' : 'sit'} on ${x.net} next to the ${q} of ${by}. ` +
          `Whenever ${one ? 'its' : 'their'} own ${q} is down, ${q} resolves to the other client instead, and anything that looks it up once, like nginx, keeps that address until it restarts. ` +
          `Give each client's service a unique name or alias.`,
        actions: down.length ? [] : [{ do: 'accept', key, label: 'Expected' }],
      });
    }
    check('Container names unique across clients', open ? 'warn' : 'pass', open ? `${plural(open, 'shared name')}` : null);
  }
  for (const d of snap?.system?.info?.disks ?? []) {
    if (d.pct >= 85) add({ key: `disk:${d.path}`, sev: d.pct >= 95 ? 'serious' : 'warn', area: 'health', scope: 'Dedi', icon: 'hard-drive', title: `${d.path} is ${Math.round(d.pct)}% full`, detail: `${(d.usedB / 1e9).toFixed(0)} of ${(d.totalB / 1e9).toFixed(0)} GB used.`, actions: [] });
  }
  const lastSample = snap?.system?.sample;
  if (lastSample?.mem >= 92) add({ key: 'mem', sev: 'warn', area: 'health', scope: 'Dedi', icon: 'memory-stick', title: `Memory is ${Math.round(lastSample.mem)}% used`, detail: 'Containers may start getting killed when memory runs out.', actions: [] });

  // ---------------- Home ----------------
  const devs = Object.values(devices ?? {});
  const online = devs.filter((d) => probe && now - d.lastSeen < 15 * 60_000);
  if (devs.length) {
    if (decisions.devicesConfirmedAt == null) {
      add({ key: 'devices:confirm', sev: 'confirm', scope: 'Home', icon: 'router', title: `Confirm the ${plural(devs.length, 'device')} on your network`, detail: 'These were on your network when the probe started. Confirm them once and any new device alerts you.', actions: [{ do: 'confirm-devices', label: 'Confirm all' }, { do: 'goto', page: 'security', jump: 'devices', label: 'See devices' }] });
      check('Home devices all known', 'confirm');
    } else {
      const unknown = devs.filter((d) => !deviceKnown(d, decisions) && !d.notMine && now - d.lastSeen < 24 * 3600_000);
      for (const d of unknown) {
        add({ key: `dev:${d.mac}`, sev: 'warn', scope: 'Home', icon: d.privateMac ? 'smartphone' : 'circle-help', title: 'Unknown device on your network', short: 'New device joined your network', badge: 'New', meta: `${d.ip} · ${d.privateMac ? 'private MAC' : 'MAC'} ${d.mac.toUpperCase()}`, detail: `${d.ip}${d.hostname ? ` (${d.hostname})` : ''} with ${d.privateMac ? "a private MAC. Phones and tablets use one per network, so it's likely someone's phone." : `MAC ${d.mac.toUpperCase()}.`}`, ago: { t: d.firstSeen, prefix: 'first seen' }, mac: d.mac, actions: [{ do: 'name-device', mac: d.mac, label: 'Name it', primary: true }, { do: 'not-mine', mac: d.mac, label: 'Not mine' }] });
      }
      const intruders = devs.filter((d) => d.notMine && now - d.lastSeen < 15 * 60_000);
      for (const d of intruders) add({ key: `intruder:${d.mac}`, sev: 'serious', scope: 'Home', icon: 'shield-alert', title: "A device you don't recognize is online", detail: `${d.ip} · ${d.mac.toUpperCase()}. Block it in the Deco app and change the Wi-Fi password if you can't place it.`, mac: d.mac, actions: [{ do: 'name-device', mac: d.mac, label: "It's mine" }] });
      check('Home devices all known', unknown.length || intruders.length ? 'warn' : 'pass');
    }
    // risky LAN ports
    const risky = [];
    for (const d of devs) for (const p of d.ports ?? []) if (RISKY_LAN_PORTS[p] && !acc[`lanport:${d.mac}:${p}`]) risky.push({ d, p });
    for (const { d, p } of risky) add({ key: `lanport:${d.mac}:${p}`, sev: 'warn', scope: 'Home', icon: 'plug-zap', title: `${RISKY_LAN_PORTS[p]} open on ${deviceName(d) ?? d.ip}`, detail: `Port ${p} on ${d.ip}. ${p === 23 || p === 2323 ? 'Telnet sends passwords in plain text and is a favorite of IoT malware.' : 'Anything on your network can reach it.'} Turn it off in the device's settings if you don't use it.`, actions: [{ do: 'accept', key: `lanport:${d.mac}:${p}`, label: 'Expected' }] });
    if (probe?.lanScanAt) check('No risky ports on home devices', risky.length ? 'warn' : 'pass');
  }
  if (probe) {
    const dns = [...(probe.net?.dns ?? [])].sort();
    if (decisions.dnsBaseline && dns.length) {
      const same = decisions.dnsBaseline.length === dns.length && decisions.dnsBaseline.every((x, i) => x === dns[i]);
      const k = `dns:${dns.join(',')}`;
      if (!same && !acc[k]) add({ key: k, sev: 'warn', scope: 'Home', icon: 'signpost', title: 'Home DNS servers changed', detail: `Now ${dns.join(', ')}, was ${decisions.dnsBaseline.join(', ')}. Malware and rogue routers change DNS to redirect you.`, actions: [{ do: 'accept-dns', value: dns, label: 'I changed it' }] });
      check(`Home DNS unchanged · ${dns.join(', ')}`, same || acc[k] ? 'pass' : 'warn');
    }
    const gw = probe.net?.gateway;
    const gwDev = devs.find((d) => d.ip === gw);
    if (decisions.gatewayMac && gwDev && gwDev.mac !== decisions.gatewayMac) {
      const k = `gwmac:${gwDev.mac}`;
      if (!acc[k]) add({ key: k, sev: 'serious', scope: 'Home', icon: 'router', title: "Your router's MAC address changed", detail: `${gw} answered from ${gwDev.mac.toUpperCase()} instead of ${decisions.gatewayMac.toUpperCase()}. Expected if you replaced the router; otherwise something may be impersonating it.`, actions: [{ do: 'accept-gateway', value: gwDev.mac, label: 'New router' }] });
      check('Router identity unchanged', acc[k] ? 'pass' : 'crit');
    } else if (decisions.gatewayMac) check('Router identity unchanged', 'pass');
  }
  const homeScan = snap?.homeScan;
  if (homeScan?.t) {
    const open = (homeScan.open ?? []).filter((p) => !acc[`homeport:${p}`]);
    if (open.length) add({ key: 'home:open', alertKeys: open.map((p) => `homeport:${p}`), sev: 'crit', scope: 'Home', icon: 'house', title: `Your home IP has ${plural(open.length, 'open port')}`, meta: open.join(' · '), detail: `${open.map((p) => `${p}${WELL_KNOWN[p] ? ` (${WELL_KNOWN[p]})` : ''}`).join(', ')} on ${homeScan.ip} answer from the internet. Usually a port forward or a UPnP rule on the router.`, ago: { t: homeScan.t, prefix: 'scanned from the dedi' }, ports: open, actions: open.map((p) => ({ do: 'accept', key: `homeport:${p}`, label: `${p} is expected` })) });
    check('Home: nothing open to the internet', open.length ? 'crit' : 'pass');
  }

  // ---------------- Client sites (the site monitor already pushes these) ----------------
  const rows = snap?.sites?.ranges?.['24h']?.rows ?? [];
  for (const r of rows.filter((x) => x.down)) add({ key: `site:down:${r.id}`, sev: 'crit', area: 'health', scope: 'Sites', icon: 'globe', title: `${r.name} is down`, detail: 'The site monitor has already sent a push with the details.', noAlert: true });
  const slow = rows.filter((x) => x.slow && !x.down);
  if (slow.length) add({ key: 'sites:slow', sev: 'warn', area: 'health', scope: 'Sites', icon: 'snail', title: `${plural(slow.length, 'site')} answered slowly`, meta: `${slow.map((r) => r.name.replace(/\.(com|co|net|org)$/, '')).join(', ')} · newest check`, detail: `${list(slow.map((r) => r.name), 7)} took over ${(Math.min(...slow.map((r) => r.lastMs)) / 1000).toFixed(1)} s on the newest check.`, noAlert: true });

  F.sort((a, b) => SEV_ORDER[a.sev] - SEV_ORDER[b.sev]);
  return { findings: F, checks, ports };
}

/** Things the user approved, for the Accepted tab. */
export function acceptedItems(decisions = EMPTY_DECISIONS, devices = {}) {
  const out = Object.entries(decisions.accepted ?? {}).map(([key, v]) => ({ key, t: v.t, label: v.label || key, kind: key.split(':')[0] }));
  if (decisions.accounts) out.push({ key: 'accounts', t: decisions.accountsAt ?? null, label: `${plural(decisions.accounts.length, 'account')} confirmed: ${list(decisions.accounts, 6)}`, kind: 'accounts' });
  if (decisions.keys) out.push({ key: 'keys', t: decisions.keysAt ?? null, label: `${plural(decisions.keys.length, 'SSH key')} confirmed`, kind: 'keys' });
  if (decisions.devicesConfirmedAt) out.push({ key: 'devices', t: decisions.devicesConfirmedAt, label: `${plural(Object.values(devices).filter((d) => d.firstSeen <= decisions.devicesConfirmedAt).length, 'home device')} confirmed`, kind: 'devices' });
  for (const d of Object.values(devices)) if (d.name && !d.self) out.push({ key: `name:${d.mac}`, t: d.namedAt ?? null, label: `${d.name} · ${d.ip}`, kind: 'device-name', undoable: false });
  return out.sort((a, b) => (b.t ?? 0) - (a.t ?? 0));
}

export const ALERT_CATEGORIES = {
  ports: 'Open ports and the firewall on the dedi',
  access: 'Logins, accounts and SSH keys',
  containers: 'Containers restarting, unhealthy or sharing names across clients',
  updates: 'Security updates and reboots',
  system: 'Disk and memory',
  devices: 'New or unknown home devices, router changes',
  homeports: 'Ports open on your home IP',
};

export function alertCategory(key) {
  const p = key.split(':')[0];
  if (['ports', 'port', 'fw', 'sock'].includes(p)) return 'ports';
  if (['acct', 'key', 'login', 'ssh'].includes(p)) return 'access';
  if (p === 'ctr' || p === 'ctrname') return 'containers';
  if (['apt', 'reboot'].includes(p)) return 'updates';
  if (['disk', 'mem'].includes(p)) return 'system';
  if (['dev', 'intruder', 'lanport', 'gwmac', 'dns'].includes(p)) return 'devices';
  if (['home', 'homeport'].includes(p)) return 'homeports';
  return 'system';
}

export const DEFAULT_SETTINGS = {
  push: { crit: true, serious: true, warn: true },
  categories: Object.fromEntries(Object.keys(ALERT_CATEGORIES).map((k) => [k, true])),
  quiet: { on: false, from: '23:00', to: '07:00' },
};

/** True when `now` falls inside quiet hours (local time of the process). */
export function inQuietHours(quiet, now = Date.now()) {
  if (!quiet?.on) return false;
  const d = new Date(now);
  const m = d.getHours() * 60 + d.getMinutes();
  const [fh, fm] = quiet.from.split(':').map(Number);
  const [th, tm] = quiet.to.split(':').map(Number);
  const f = fh * 60 + fm;
  const t = th * 60 + tm;
  return f <= t ? m >= f && m < t : m >= f || m < t;
}

/** Counts for the checks ring. */
export function ringCounts(checks) {
  const c = { crit: 0, warn: 0, confirm: 0, pass: 0 };
  for (const x of checks) if (x.state in c) c[x.state]++;
  return { ...c, total: c.crit + c.warn + c.confirm + c.pass };
}

export { isPrivateIp };
