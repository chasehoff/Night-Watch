// Host stats from /proc and statfs. CPU and network rates are diffs against the previous run.
import { readFile, statfs } from 'node:fs/promises';
import os from 'node:os';
import { parseProcStat, cpuPct, parseMeminfo, parseNetDev, parseLoadavg, isPrivateIp } from '../lib/parse.mjs';

const read = (p) => readFile(p, 'utf8').catch(() => '');

async function disk(path) {
  try {
    const s = await statfs(path);
    const total = s.blocks * s.bsize;
    const used = (s.blocks - s.bfree) * s.bsize;
    const avail = s.bavail * s.bsize;
    // like df: used / (used + available to non-root)
    return { path, totalB: total, usedB: used, pct: used + avail ? Math.round((used / (used + avail)) * 1000) / 10 : null };
  } catch {
    return null;
  }
}

function publicIpv4() {
  for (const [name, addrs] of Object.entries(os.networkInterfaces())) {
    if (/^(lo|docker|br-|veth)/.test(name)) continue;
    for (const a of addrs ?? []) if (a.family === 'IPv4' && !a.internal && !isPrivateIp(a.address)) return a.address;
  }
  return null;
}

async function osName() {
  const text = await read('/etc/os-release');
  return (text.match(/^PRETTY_NAME="?([^"\n]+)"?/m) || [])[1] || `${os.type()} ${os.release()}`;
}

/**
 * @param prev  { cpu, net, t } from the last run (or null)
 * @returns { sample, info, carry } sample = numbers for the series, carry = what the next run diffs against
 */
export async function collectSystem(prev, now = Date.now()) {
  const [stat, mem, load, up, net, rootDisk, bootDisk, osPretty] = await Promise.all([
    read('/proc/stat'),
    read('/proc/meminfo'),
    read('/proc/loadavg'),
    read('/proc/uptime'),
    read('/proc/net/dev'),
    disk('/'),
    disk('/boot'),
    osName(),
  ]);
  const cpu = parseProcStat(stat);
  const memory = parseMeminfo(mem);
  const netNow = parseNetDev(net);
  const dt = prev?.t ? (now - prev.t) / 1000 : 0;
  const rate = (a, b) => (dt > 0 && b >= a ? ((b - a) * 8) / dt / 1e6 : null); // Mb/s

  const cores = (stat.match(/^cpu\d+ /gm) || []).length || os.cpus().length;
  const [l1, l5, l15] = parseLoadavg(load);
  const sample = {
    cpu: cpuPct(prev?.cpu, cpu),
    mem: memory.totalB ? (memory.usedB / memory.totalB) * 100 : null,
    memGB: memory.usedB / 1e9,
    netIn: prev?.net ? rate(prev.net.rx, netNow.rx) : null,
    netOut: prev?.net ? rate(prev.net.tx, netNow.tx) : null,
    load: l1,
    disk: rootDisk?.pct ?? null,
  };
  const info = {
    host: os.hostname(),
    ip: publicIpv4(),
    os: osPretty,
    kernel: os.release(),
    cores,
    memTotalB: memory.totalB,
    load: [l1, l5, l15],
    uptimeS: Number(up.split(/\s+/)[0]) || null,
    disks: [rootDisk, bootDisk].filter(Boolean).filter((d, i, a) => a.findIndex((x) => x.totalB === d.totalB && x.usedB === d.usedB) === i),
    ifaces: netNow.ifaces,
  };
  return { sample, info, carry: { cpu, net: { rx: netNow.rx, tx: netNow.tx }, t: now } };
}
