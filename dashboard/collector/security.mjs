// Security facts about the dedi: accounts, SSH keys and config, listening sockets, firewall,
// updates, reboot flag, and the SSH journal. Every command is read-only.
import { execFile } from 'node:child_process';
import { readFile, access } from 'node:fs/promises';
import { join } from 'node:path';
import os from 'node:os';
import { parseIptablesRules, reachableChains } from '../lib/dockeruser.mjs';
import {
  parsePasswd,
  parseGroup,
  parseAuthorizedKeys,
  parseSshdT,
  parseSs,
  parseUfw,
  parseAptUpgradable,
  parseSshLog,
} from '../lib/parse.mjs';

const ENV = { ...process.env, LANG: 'C', LC_ALL: 'C' };

export function run(cmd, args, { timeoutMs = 20_000, allowFail = true } = {}) {
  return new Promise((resolve) => {
    execFile(cmd, args, { env: ENV, timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (err && !allowFail) return resolve({ ok: false, out: '', err: String(stderr || err.message) });
      resolve({ ok: !err, out: String(stdout), err: String(stderr || (err ? err.message : '')) });
    });
  });
}

const readText = (p) => readFile(p, 'utf8').catch(() => null);
const exists = (p) => access(p).then(() => true, () => false);

export async function collectAccounts() {
  const [passwd, group] = await Promise.all([readText('/etc/passwd'), readText('/etc/group')]);
  if (!passwd) return null;
  const groups = parseGroup(group ?? '');
  const accounts = [];
  for (const a of parsePasswd(passwd)) {
    const homeExists = a.home ? await exists(a.home) : false;
    const keys = [];
    for (const f of ['authorized_keys', 'authorized_keys2']) {
      const text = homeExists ? await readText(join(a.home, '.ssh', f)) : null;
      if (text) keys.push(...parseAuthorizedKeys(text).map((k) => ({ ...k, file: f })));
    }
    accounts.push({
      user: a.user,
      uid: a.uid,
      shell: a.shell.split('/').pop(),
      home: a.home,
      homeExists,
      groups: groups.get(a.user) ?? [],
      keys,
    });
  }
  return accounts;
}

export async function collectSshd() {
  const r = await run('sshd', ['-T']);
  const alt = r.ok ? r : await run('/usr/sbin/sshd', ['-T']);
  if (!alt.ok) return null;
  const c = parseSshdT(alt.out);
  return {
    passwordAuth: c.passwordauthentication ?? null,
    kbdInteractive: c.kbdinteractiveauthentication ?? c.challengeresponseauthentication ?? null,
    permitRootLogin: c.permitrootlogin ?? null,
    pubkeyAuth: c.pubkeyauthentication ?? null,
    port: c.port ?? '22',
  };
}

export async function collectListening() {
  const [tcp, udp] = await Promise.all([run('ss', ['-Htlnp']), run('ss', ['-Hulnp'])]);
  const tag = (proto) => (s) => ({ ...s, proto });
  return [...parseSs(tcp.out).map(tag('tcp')), ...parseSs(udp.out).map(tag('udp'))];
}

export async function collectFirewall() {
  const [r, dockerUser] = await Promise.all([run('ufw', ['status', 'verbose']), collectDockerUser().catch(() => null)]);
  const ufw = !r.ok && !r.out ? { installed: false } : { installed: true, ...parseUfw(r.out) };
  return dockerUser ? { ...ufw, dockerUser } : ufw;
}

/**
 * Traffic to Docker-published ports is forwarded past UFW, but passes the DOCKER-USER chain first.
 * Keeps that chain and every chain it jumps to, plus the internet-facing interface and its addresses,
 * so lib/dockeruser.mjs can tell which published ports the host really drops. Null without DOCKER-USER.
 */
export async function collectDockerUser() {
  const route = await run('ip', ['-o', '-4', 'route', 'show', 'default']);
  const wanIf = (route.out.match(/\bdev (\S+)/) || [])[1] || null;
  const addrs = (wanIf && os.networkInterfaces()[wanIf]) || [];
  const ips4 = addrs.filter((a) => a.family === 'IPv4' && !a.internal).map((a) => a.address);
  const ips6 = addrs.filter((a) => a.family === 'IPv6' && !a.internal && !/^(fe80|fc|fd)/i.test(a.address)).map((a) => a.address);
  const v4 = await run('iptables', ['-w', '5', '-S']);
  const chains4 = v4.ok ? reachableChains(parseIptablesRules(v4.out)) : null;
  if (!chains4) return null;
  let chains6 = null;
  if (ips6.length) {
    const v6 = await run('ip6tables', ['-w', '5', '-S']);
    chains6 = v6.ok ? reachableChains(parseIptablesRules(v6.out)) : null;
  }
  return { wanIf, v4: { ips: ips4, chains: chains4 }, v6: { ips: ips6, chains: chains6 } };
}

export async function collectUpdates() {
  const r = await run('apt', ['list', '--upgradable'], { timeoutMs: 60_000 });
  const parsed = parseAptUpgradable(r.out);
  const [uu, auto] = await Promise.all([
    run('dpkg-query', ['-W', '-f=${Status}', 'unattended-upgrades']),
    readText('/etc/apt/apt.conf.d/20auto-upgrades'),
  ]);
  const unattendedInstalled = /install ok installed/.test(uu.out);
  const unattendedEnabled = unattendedInstalled && /Unattended-Upgrade\s+"1"/.test(auto ?? '');
  return {
    total: parsed.total,
    security: parsed.security,
    packages: parsed.packages.filter((p) => p.security).slice(0, 200).map((p) => ({ name: p.name, from: p.from, to: p.to })),
    unattendedInstalled,
    unattendedEnabled,
  };
}

export async function collectReboot() {
  const required = await exists('/var/run/reboot-required');
  const pkgs = required ? ((await readText('/var/run/reboot-required.pkgs')) ?? '').split('\n').filter(Boolean) : [];
  return { required, pkgs };
}

export async function collectFail2ban() {
  const r = await run('systemctl', ['is-active', 'fail2ban']);
  return { active: r.out.trim() === 'active' };
}

/**
 * New sshd journal lines since `cursor`. On the first run, reads `firstRunDays` back.
 * @returns { events, cursor }
 */
export async function readSshJournal(cursor, { firstRunDays = 7, now = Date.now() } = {}) {
  const args = ['-t', 'sshd', '-t', 'sshd-session', '-o', 'short-unix', '--no-pager', '--show-cursor'];
  if (cursor) args.push(`--after-cursor=${cursor}`);
  else args.push(`--since=@${Math.floor((now - firstRunDays * 86_400_000) / 1000)}`);
  const r = await run('journalctl', args, { timeoutMs: 60_000 });
  const m = r.out.match(/^-- cursor: (.+)$/m);
  return { events: parseSshLog(r.out), cursor: m ? m[1].trim() : cursor, ok: r.ok };
}
