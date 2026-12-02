// Pure parsers for Linux and Windows command output. No I/O here, so every one is unit-tested.
import { createHash } from 'node:crypto';

// ---------- /proc ----------

/** First "cpu" line of /proc/stat -> { idle, total } jiffies. */
export function parseProcStat(text) {
  const line = text.split('\n').find((l) => l.startsWith('cpu '));
  if (!line) return null;
  const n = line.trim().split(/\s+/).slice(1).map(Number);
  const [user, nice, system, idle, iowait = 0, irq = 0, softirq = 0, steal = 0] = n;
  return { idle: idle + iowait, total: user + nice + system + idle + iowait + irq + softirq + steal };
}

export function cpuPct(prev, cur) {
  if (!prev || !cur) return null;
  const dt = cur.total - prev.total;
  if (dt <= 0) return null;
  return Math.max(0, Math.min(100, (1 - (cur.idle - prev.idle) / dt) * 100));
}

/** /proc/meminfo -> bytes. "Used" follows free(1): total minus available. */
export function parseMeminfo(text) {
  const kb = (k) => Number((text.match(new RegExp(`^${k}:\\s+(\\d+)`, 'm')) || [])[1] || 0) * 1024;
  const totalB = kb('MemTotal');
  const availB = kb('MemAvailable');
  return { totalB, usedB: Math.max(0, totalB - availB) };
}

const VIRTUAL_IFACE = /^(lo|docker\d*|br-|veth|virbr|tun|tap|wg|cni|flannel|cali|vxlan)/;

/** /proc/net/dev -> byte counters summed over physical interfaces. */
export function parseNetDev(text) {
  let rx = 0;
  let tx = 0;
  const ifaces = [];
  for (const line of text.split('\n').slice(2)) {
    const m = line.match(/^\s*([^:]+):\s*(.*)$/);
    if (!m || VIRTUAL_IFACE.test(m[1])) continue;
    const f = m[2].trim().split(/\s+/).map(Number);
    rx += f[0];
    tx += f[8];
    ifaces.push(m[1]);
  }
  return { rx, tx, ifaces };
}

export const parseLoadavg = (text) => text.trim().split(/\s+/).slice(0, 3).map(Number);

// ---------- sockets and firewall ----------

/** `ss -Htlnp` (or -Hulnp) -> [{ addr, port, proc }] */
export function parseSs(text) {
  const out = [];
  for (const line of text.split('\n')) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 5) continue;
    const local = parts[0] === 'UNCONN' || parts[0] === 'LISTEN' ? parts[3] : parts[4];
    const i = local.lastIndexOf(':');
    if (i < 0) continue;
    const port = Number(local.slice(i + 1));
    if (!Number.isInteger(port)) continue;
    const addr = local.slice(0, i).replace(/^\[|\]$/g, '').replace(/%.*$/, '');
    const proc = (line.match(/users:\(\("([^"]+)"/) || [])[1] || null;
    out.push({ addr: addr === '*' ? '0.0.0.0' : addr, port, proc });
  }
  return out;
}

/** True when a listen address can take connections from outside the host. */
export function isWildcardOrPublic(addr) {
  if (addr === '0.0.0.0' || addr === '::' || addr === '*') return true;
  if (/^127\.|^::1$|^localhost$/.test(addr)) return false;
  return !isPrivateIp(addr);
}

export function isPrivateIp(ip) {
  return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|fc|fd|fe80:)/i.test(ip);
}

/** `ufw status verbose` -> { active, defaultIncoming, allow: Set of "port/proto" strings } */
export function parseUfw(text) {
  const active = /^Status:\s*active/m.test(text);
  const defaultIncoming = (text.match(/^Default:\s*(\w+)\s*\(incoming\)/m) || [])[1] || null;
  const allow = new Set();
  const rules = [];
  for (const line of text.split('\n')) {
    const m = line.match(/^(\d+)(?::(\d+))?(?:\/(tcp|udp))?(?:\s+\([^)]*\))?\s+ALLOW(?: IN)?\s+(.+?)\s*(?:#\s*(.*))?$/);
    if (!m) continue;
    const [, lo, hi, proto, from, comment] = m;
    if (!/^Anywhere/.test(from)) continue;
    const v6 = /\(v6\)/.test(line);
    rules.push({ port: Number(lo), toPort: hi ? Number(hi) : Number(lo), proto: proto || 'any', v6, comment: comment || null });
    for (let p = Number(lo); p <= Number(hi || lo); p++) {
      for (const pr of proto ? [proto] : ['tcp', 'udp']) allow.add(`${p}/${pr}`);
      if (p - Number(lo) > 2000) break;
    }
  }
  return { active, defaultIncoming, allow: [...allow], rules };
}

// ---------- accounts and SSH ----------

const NO_LOGIN = /(nologin|\/false|\/sync|\/shutdown|\/halt)$/;

/** /etc/passwd -> accounts that can log in (a real shell). */
export function parsePasswd(text) {
  return text
    .split('\n')
    .filter((l) => l && !l.startsWith('#'))
    .map((l) => {
      const [user, , uid, gid, , home, shell] = l.split(':');
      return { user, uid: Number(uid), gid: Number(gid), home, shell };
    })
    .filter((a) => a.shell && !NO_LOGIN.test(a.shell));
}

/** /etc/group -> Map(user -> [group names]) for the groups that matter. */
export function parseGroup(text, interesting = ['sudo', 'admin', 'wheel', 'docker', 'adm', 'lxd', 'root']) {
  const map = new Map();
  for (const l of text.split('\n')) {
    const [name, , , members] = l.split(':');
    if (!interesting.includes(name) || !members) continue;
    for (const u of members.trim().split(',').filter(Boolean)) map.set(u, [...(map.get(u) || []), name]);
  }
  return map;
}

/** OpenSSH-style SHA256 fingerprint of a base64 public key blob. */
export function keyFingerprint(b64) {
  return 'SHA256:' + createHash('sha256').update(Buffer.from(b64, 'base64')).digest('base64').replace(/=+$/, '');
}

const KEY_TYPE = /^(ssh-(rsa|dss|ed25519)|ecdsa-sha2-nistp\d+|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)$/;

/** authorized_keys -> [{ type, fingerprint, comment, restricted }] */
export function parseAuthorizedKeys(text) {
  const out = [];
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const tokens = line.match(/(?:[^\s"]+|"[^"]*")+/g) || [];
    const i = tokens.findIndex((t) => KEY_TYPE.test(t));
    if (i < 0 || !tokens[i + 1]) continue;
    out.push({
      type: tokens[i],
      fingerprint: keyFingerprint(tokens[i + 1]),
      comment: tokens.slice(i + 2).join(' ') || null,
      restricted: i > 0,
    });
  }
  return out;
}

/** `sshd -T` -> { key: value } with lower-case keys. */
export function parseSshdT(text) {
  const out = {};
  for (const l of text.split('\n')) {
    const m = l.match(/^(\S+)\s+(.*)$/);
    if (m) out[m[1].toLowerCase()] = m[2].trim();
  }
  return out;
}

/**
 * `journalctl -o short-unix -t sshd -t sshd-session` lines -> events.
 * kind 'ok' for an accepted login, 'fail' for a failed or abandoned attempt.
 */
export function parseSshLog(text) {
  const out = [];
  for (const line of text.split('\n')) {
    const tm = line.match(/^(\d+)(?:\.\d+)?\s/);
    if (!tm) continue;
    const t = Number(tm[1]) * 1000;
    let m;
    if ((m = line.match(/Accepted (\S+) for (\S+) from (\S+) port \d+(?: ssh2(?:: \S+ (SHA256:\S+))?)?/))) {
      out.push({ t, kind: 'ok', method: m[1], user: m[2], ip: m[3], fp: m[4] || null });
    } else if ((m = line.match(/Failed \S+ for (?:invalid user )?(\S+) from (\S+) port/))) {
      out.push({ t, kind: 'fail', user: m[1], ip: m[2] });
    } else if ((m = line.match(/Invalid user (\S*) from (\S+) port/))) {
      out.push({ t, kind: 'fail', user: m[1] || '', ip: m[2] });
    } else if ((m = line.match(/Connection closed by (?:authenticating|invalid) user (\S+) (\S+) port \d+ \[preauth\]/))) {
      out.push({ t, kind: 'fail', user: m[1], ip: m[2] });
    }
  }
  return out;
}

/** `apt list --upgradable` -> counts and the security packages. */
export function parseAptUpgradable(text) {
  const pkgs = [];
  for (const l of text.split('\n')) {
    const m = l.match(/^([^/\s]+)\/(\S+)\s+(\S+)\s+\S+\s+\[upgradable from: ([^\]]+)\]/);
    if (m) pkgs.push({ name: m[1], to: m[3], from: m[4], security: /-security/.test(m[2]) });
  }
  return { total: pkgs.length, security: pkgs.filter((p) => p.security).length, packages: pkgs };
}

// ---------- home network (Windows and Linux) ----------

const normMac = (m) => m.toLowerCase().replace(/-/g, ':');
const SPECIAL_MAC = /^(ff:ff:ff:ff:ff:ff|01:00:5e|33:33|00:00:00:00:00:00)/;

/** Windows `arp -a` -> dynamic entries [{ ip, mac, iface }] */
export function parseArpWindows(text) {
  const out = [];
  let iface = null;
  for (const line of text.split('\n')) {
    const h = line.match(/^Interface:\s+(\S+)/);
    if (h) {
      iface = h[1];
      continue;
    }
    const m = line.match(/^\s+(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}(?:-[0-9a-f]{2}){5})\s+dynamic/i);
    if (m && !SPECIAL_MAC.test(normMac(m[2]))) out.push({ ip: m[1], mac: normMac(m[2]), iface });
  }
  return out;
}

/** Linux `ip -4 neigh` -> reachable/stale entries [{ ip, mac, iface }] */
export function parseIpNeigh(text) {
  const out = [];
  for (const line of text.split('\n')) {
    const m = line.match(/^(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)\s+lladdr\s+([0-9a-f:]{17})\s+(\S+)/i);
    if (m && !/FAILED|INCOMPLETE/.test(m[4]) && !SPECIAL_MAC.test(normMac(m[3]))) out.push({ ip: m[1], mac: normMac(m[3]), iface: m[2] });
  }
  return out;
}

/** A locally administered MAC: phones and tablets make these up per network. */
export function isPrivateMac(mac) {
  const second = parseInt(mac.replace(/[^0-9a-f]/gi, '')[1], 16);
  return (second & 2) === 2;
}

/** Windows `route print -4 0.0.0.0` -> default gateway IP (lowest metric). */
export function parseRouteWindows(text) {
  const rows = [...text.matchAll(/^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)/gm)];
  rows.sort((a, b) => Number(a[3]) - Number(b[3]));
  return rows[0] ? { gateway: rows[0][1], localIp: rows[0][2] } : null;
}

/** Linux `ip -4 route show default` -> default gateway. */
export function parseIpRoute(text) {
  const m = text.match(/^default via (\S+) dev (\S+)(?:.*?src (\S+))?/m);
  return m ? { gateway: m[1], iface: m[2], localIp: m[3] || null } : null;
}

/** `ping` output (Windows or Linux) -> round-trip ms, or null when no reply. */
export function parsePing(text) {
  const m = text.match(/time[=<]\s*([\d.]+)\s*ms/i);
  return m ? Number(m[1]) : null;
}

/** `ping` output with several echoes -> { ms: average round trip or null, loss: 0..1 }. */
export function parsePingStats(text, sent) {
  const times = [...text.matchAll(/time[=<]\s*([\d.]+)\s*ms/gi)].map((m) => Number(m[1]));
  const n = sent || Math.max(times.length, 1);
  const ms = times.length ? Math.round((times.reduce((a, b) => a + b, 0) / times.length) * 10) / 10 : null;
  return { ms, loss: Math.min(1, Math.max(0, 1 - times.length / n)) };
}

// ---------- IPv4 helpers ----------

export const ipToInt = (ip) => ip.split('.').reduce((a, o) => (a << 8) + Number(o), 0) >>> 0;
export const intToIp = (n) => [24, 16, 8, 0].map((s) => (n >>> s) & 255).join('.');

/** All host addresses in a subnet, capped so a /16 never turns into 65k probes. */
export function subnetHosts(ip, netmask, cap = 1024) {
  const mask = ipToInt(netmask);
  const net = ipToInt(ip) & mask;
  const size = (~mask >>> 0) + 1;
  if (size > cap * 4) {
    // too big: sweep only the /22 around our own address
    return subnetHosts(ip, '255.255.252.0', cap);
  }
  const out = [];
  for (let i = 1; i < size - 1 && out.length < cap; i++) out.push(intToIp((net + i) >>> 0));
  return out;
}

export function cidr(ip, netmask) {
  const bits = ipToInt(netmask).toString(2).replace(/0+$/, '').length;
  return `${intToIp((ipToInt(ip) & ipToInt(netmask)) >>> 0)}/${bits}`;
}
