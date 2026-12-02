// Pure: fold one home-probe report into the stored probe status, device registry, decisions and series.
import { isPrivateMac, isPrivateIp } from '../lib/parse.mjs';
import { addSample } from '../lib/series.mjs';
import { exposure } from '../lib/findings.mjs';

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const isIp = (s) => typeof s === 'string' && IPV4.test(s) && s.split('.').every((n) => Number(n) <= 255);
const str = (s, max = 80) => (typeof s === 'string' ? s.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, max) : null);
const num = (n, lo = 0, hi = 1e7) => (typeof n === 'number' && Number.isFinite(n) && n >= lo && n <= hi ? n : null);
const ports = (xs) => (Array.isArray(xs) ? [...new Set(xs.filter((p) => Number.isInteger(p) && p > 0 && p < 65536))].sort((a, b) => a - b).slice(0, 64) : []);

export function normMac(mac) {
  if (typeof mac !== 'string') return null;
  const hex = mac.toLowerCase().replace(/[^0-9a-f]/g, '');
  if (hex.length !== 12) return null;
  const m = hex.match(/../g).join(':');
  if (m === 'ff:ff:ff:ff:ff:ff' || m === '00:00:00:00:00:00') return null;
  if (parseInt(hex.slice(0, 2), 16) & 1) return null; // multicast
  return m;
}

export const ONLINE_MS = 15 * 60_000;

/**
 * @returns { probe, devices, decisions, decisionsChanged, activity }
 * `series` (probe-series store) is updated in place.
 */
export function applyProbeReport({ report, prevProbe = null, devices = {}, decisions = {}, series, publicIp = null, now = Date.now() }) {
  const r = report ?? {};
  const net = {
    localIp: isIp(r.net?.localIp) ? r.net.localIp : null,
    gateway: isIp(r.net?.gateway) ? r.net.gateway : null,
    netmask: isIp(r.net?.netmask) ? r.net.netmask : null,
    cidr: typeof r.net?.cidr === 'string' && /^[\d.]+\/\d{1,2}$/.test(r.net.cidr) ? r.net.cidr : null,
    dns: Array.isArray(r.net?.dns) ? r.net.dns.filter((d) => typeof d === 'string' && /^[0-9a-f.:%]+$/i.test(d)).slice(0, 8) : [],
    iface: str(r.net?.iface, 60),
  };
  const latency = r.latency ? { target: str(r.latency.target, 60), ms: num(r.latency.ms, 0, 60_000), loss: num(r.latency.loss, 0, 1) } : null;
  const gateway = r.gateway ? { ms: num(r.gateway.ms, 0, 60_000), loss: num(r.gateway.loss, 0, 1) } : null;
  const selfMac = normMac(r.self?.mac);
  const activity = [];
  const devs = structuredClone(devices ?? {});
  const dec = structuredClone(decisions ?? {});
  let decisionsChanged = false;

  // Network sweep: who answered ARP this time.
  if (r.sweep && Array.isArray(r.sweep.devices)) {
    const fresh = [];
    for (const d of r.sweep.devices.slice(0, 1024)) {
      const mac = normMac(d?.mac);
      if (!mac || !isIp(d.ip) || !isPrivateIp(d.ip)) continue;
      let cur = devs[mac];
      if (!cur) {
        cur = devs[mac] = { mac, ip: d.ip, firstSeen: now, lastSeen: now, privateMac: isPrivateMac(mac) };
        fresh.push(cur);
      }
      cur.ip = d.ip;
      cur.lastSeen = now;
      const host = str(d.hostname, 80);
      if (host) cur.hostname = host;
      cur.router = d.ip === net.gateway || undefined;
      cur.self = mac === selfMac || undefined;
      if (cur.self && !cur.name) cur.os = str(r.os, 60);
    }
    const watching = dec.devicesConfirmedAt != null;
    if (fresh.length && !prevProbe?.sweepAt) {
      activity.push({ t: now, kind: 'info', title: `Home probe found ${fresh.length} device${fresh.length === 1 ? '' : 's'}`, detail: `${net.cidr ?? 'your network'} · Home`, area: 'Home' });
    } else if (watching) {
      for (const d of fresh) activity.push({ t: now, kind: 'warn', title: 'New device on your network', detail: `${d.ip}${d.privateMac ? ' · private MAC' : ''} · Home`, area: 'Home' });
    }
    // At most 500 devices; forget the ones not seen for 90 days.
    const all = Object.values(devs).sort((a, b) => b.lastSeen - a.lastSeen);
    for (const d of all.slice(500)) delete devs[d.mac];
    for (const d of all) if (now - d.lastSeen > 90 * 86_400_000 && !d.name) delete devs[d.mac];
  }

  // Hourly scan of risky ports on each device.
  if (r.lanScan && typeof r.lanScan.results === 'object' && r.lanScan.results) {
    const byIp = new Map(Object.values(devs).filter((d) => now - d.lastSeen < ONLINE_MS).map((d) => [d.ip, d]));
    for (const [ip, open] of Object.entries(r.lanScan.results).slice(0, 1024)) {
      const d = byIp.get(ip);
      if (d) d.ports = ports(open);
    }
  }

  // Silent baselines the first time we see them.
  const dns = [...net.dns].sort();
  if (dec.dnsBaseline == null && dns.length) {
    dec.dnsBaseline = dns;
    decisionsChanged = true;
  }
  const gw = Object.values(devs).find((d) => d.router && now - d.lastSeen < ONLINE_MS);
  if (dec.gatewayMac == null && gw) {
    dec.gatewayMac = gw.mac;
    decisionsChanged = true;
  }

  const dediScan = r.dediScan && isIp(r.dediScan.host) ? { t: now, host: r.dediScan.host, open: ports(r.dediScan.open), closed: ports(r.dediScan.closed) } : prevProbe?.dediScan ?? null;
  const probe = {
    host: str(r.host, 60),
    os: str(r.os, 60),
    version: str(r.version, 20),
    self: { ip: isIp(r.self?.ip) ? r.self.ip : net.localIp, mac: selfMac },
    net,
    latency,
    gateway,
    publicIp: isIp(publicIp) && !isPrivateIp(publicIp) ? publicIp : prevProbe?.publicIp ?? null,
    receivedAt: now,
    sweepAt: r.sweep ? now : prevProbe?.sweepAt ?? null,
    lanScanAt: r.lanScan ? now : prevProbe?.lanScanAt ?? null,
    dediScan,
    intervalSec: num(r.intervalSec, 10, 3600) ?? 60,
  };
  if (probe.publicIp && prevProbe?.publicIp && probe.publicIp !== prevProbe.publicIp) {
    activity.push({ t: now, kind: 'plain', title: 'Home IP address changed', detail: `${prevProbe.publicIp} → ${probe.publicIp} · Home`, area: 'Home' });
  }

  if (series) {
    const online = Object.values(devs).filter((d) => now - d.lastSeen < ONLINE_MS).length;
    addSample(series, now, {
      lat: latency?.ms ?? null,
      gw: gateway?.ms ?? null,
      loss: latency?.loss != null ? latency.loss * 100 : null,
      online: probe.sweepAt && now - probe.sweepAt < ONLINE_MS ? online : null,
    });
  }
  return { probe, devices: devs, decisions: dec, decisionsChanged, activity };
}

export const DEDI_SCAN_EVERY_MS = 15 * 60_000;
// "Scan now" never runs the outside scan more often than this. Each scan opens one connection to sshd,
// and fail2ban's default is 5 tries in 10 minutes, so repeated clicks must not add up to a ban of the home IP.
export const DEDI_SCAN_MIN_GAP_MS = 5 * 60_000;

/** What the probe should scan on the dedi from outside: every public TCP port the dedi listens on. */
export function dediScanPlan(snap, decisions, probe, requests, now = Date.now()) {
  const host = snap?.system?.info?.ip;
  if (!host) return null;
  const list = exposure(snap, decisions).filter((p) => p.proto === 'tcp').map((p) => p.port);
  const last = probe?.dediScan?.t ?? 0;
  const due = now - last > DEDI_SCAN_EVERY_MS || ((requests?.scanAt ?? 0) > last && now - last > DEDI_SCAN_MIN_GAP_MS);
  return { host, ports: [...new Set(list)].slice(0, 64), due };
}
