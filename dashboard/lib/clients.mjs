// Pure: the Clients page. Groups everything on the dedi by who it is for: Coolify projects (containers),
// Nginx Proxy Manager routes (public domains), the site monitor's sites, certificate and domain expiry,
// open findings and recent activity.
//
// Which client a project belongs to, first match wins:
//   1. the user's choice on the Clients page (decisions.clientAssign)
//   2. "projects" listed under the client in sites.json
//   3. Coolify and Nginx Proxy Manager themselves (infrastructure)
//   4. a route to the project serves a domain listed for a client (its sites or "domains" in sites.json)
//   5. the project's name matches a client's name ("star-ledger" -> StarLedger)
//   6. a readable project name becomes a client of its own ("sunset-landscaping" -> Sunset Landscaping)
//   7. Coolify's random project ids are left unassigned, with a guess
import { nameClashes } from './netnames.mjs';

const DAY = 86_400_000;
const UP = new Set(['r', 'h', 'u', 's']);
const TONE_RANK = { crit: 0, serious: 1, warn: 2, good: 3 };
const KIND_RANK = { client: 0, game: 1, infra: 2 };
const ID24 = /^[a-z0-9]{24}$/;
const GAME_IMAGE = /minecraft|satisfactory|steamcmd|valheim|factorio|terraria|palworld|enshrouded|crafty|windrose|7dtd|ark-server/i;
const DB_IMAGE = /postgres|mysql|mariadb|mongo|clickhouse|timescale|couchdb|influxdb/i;
const CACHE_IMAGE = /redis|valkey|memcached|keydb|dragonfly/i;

export const projectKey = (c) => c.project || c.name;
export const slugify = (s) =>
  String(s)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'client';
const compact = (s) => String(s).toLowerCase().replace(/[^a-z0-9]/g, '');
const bare = (h) => String(h).toLowerCase().replace(/\.$/, '').replace(/^www\./, '');
const isIp = (h) => /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || String(h).includes(':');
const publicHost = (h) => Boolean(h) && h !== '_' && h.includes('.') && !isIp(h) && !/(^|\.)(sslip|nip)\.io$/.test(h) && !/\.(local|internal|lan)$/.test(h);
const onNet = (c, net) => (c.nets ?? []).some((n) => n.net === net);
const titleCase = (p) =>
  String(p)
    .split(/[-_.\s]+/)
    .filter(Boolean)
    .map((w) => w[0].toUpperCase() + w.slice(1))
    .join(' ');
const median = (xs) => {
  const s = xs.filter(Number.isFinite).sort((a, b) => a - b);
  if (!s.length) return null;
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : Math.round((s[m - 1] + s[m]) / 2);
};

/** A stable hue (160-300, the blue-violet end) for a client's avatar. */
export function hue(name) {
  let x = 0;
  for (const ch of String(name)) x = (x * 31 + ch.charCodeAt(0)) >>> 0;
  return 160 + (x % 141);
}

/** "Foam Solutions" -> FS, "StarLedger" -> SL, "Noderith" -> NO. */
export function initials(name) {
  const words = String(name)
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .replace(/[^A-Za-z0-9 ]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (!words.length) return '?';
  if (words.length === 1) return words[0].slice(0, 2).toUpperCase();
  return (words[0][0] + words[1][0]).toUpperCase();
}

/** The service's short name: "api-o12oalwcs808vz3f8u3b3uv6" -> api, "shop-worker-1" (project shop) -> worker. */
export function serviceName(c) {
  let n = String(c.name).toLowerCase();
  const p = String(c.project ?? '').toLowerCase();
  n = n.replace(/^[a-z0-9]{24}-/, '').replace(/-[a-z0-9]{24}(?:-.*)?$/, '');
  if (p && n.startsWith(`${p}-`) && n.length > p.length + 1) n = n.slice(p.length + 1);
  n = n.replace(/-\d+$/, '');
  // A bare Coolify id or number says nothing; the Coolify resource name (the label) does
  if (!n || ID24.test(n) || /^\d+$/.test(n)) {
    const l = String(c.label ?? '').split(' · ')[0].replace(/-[a-z0-9]{24}$/, '');
    return l && !ID24.test(l) ? l : c.name;
  }
  return n;
}

/** Nginx Proxy Manager, by image, name or project: a locally rebuilt image no longer says what it is. */
const isNpm = (c) => /nginx-proxy-manager/i.test(`${c.image ?? ''} ${c.name} ${c.project ?? ''}`);

function role(c) {
  const img = c.image ?? '';
  if (DB_IMAGE.test(img)) return { role: 'database', icon: 'database' };
  if (CACHE_IMAGE.test(img)) return { role: 'cache', icon: 'database' };
  if (GAME_IMAGE.test(img)) return { role: 'game server', icon: 'gamepad-2' };
  return { role: null, icon: 'box' };
}

/** A configured client whose name matches the project's ("allfavor-quoting" -> Allfavor Technology). */
function nameMatch(text, names) {
  const ct = compact(text);
  const t0 = slugify(text).split('-')[0];
  for (const n of names) {
    const cn = compact(n);
    if (ct.length >= 5 && cn.length >= 5 && (ct.startsWith(cn) || cn.startsWith(ct))) return n;
    const n0 = slugify(n).split('-')[0];
    if (n0.length >= 4 && t0 === n0) return n;
  }
  return null;
}

function builtin(cs) {
  if (cs.some(isNpm)) return { name: 'Nginx Proxy Manager', kind: 'infra', icon: 'signpost' };
  if (cs.length && cs.every((c) => /^coolify(-|$)/.test(c.name))) return { name: 'Coolify', kind: 'infra', icon: 'rocket' };
  return null;
}

/**
 * @param snap       collector snapshot (full containers with nets and refs, routes, sites.clients, sites.expiry)
 * @param findings   computeFindings(...).findings
 * @param activity   the merged activity feed (snapshot + dashboard notes)
 * @param decisions  decisions.json (clientAssign: { project: { client, t } })
 */
export function buildClients({ snap = null, findings = [], activity = [], decisions = {}, now = Date.now() } = {}) {
  const ctrs = snap?.docker?.containers ?? [];
  const cfg = snap?.sites?.clients ?? { groups: [], sites: [] };
  const expiry = snap?.sites?.expiry ?? null;
  const rows30 = new Map((snap?.sites?.ranges?.['30d']?.rows ?? []).map((r) => [r.id, r]));
  const rows24 = new Map((snap?.sites?.ranges?.['24h']?.rows ?? []).map((r) => [r.id, r]));

  // ---------- clients from sites.json ----------
  const clients = new Map(); // lower-case name -> client
  const addClient = (name, kind = 'client', icon = null) => {
    const k = name.toLowerCase();
    if (!clients.has(k)) clients.set(k, { name, kind, icon, configured: false, projects: [], how: {}, cfgDomains: [], sites: [] });
    return clients.get(k);
  };
  for (const g of cfg.groups ?? []) {
    const c = addClient(g.name, g.kind);
    c.kind = g.kind;
    c.configured = true;
    c.cfgDomains.push(...(g.domains ?? []).map(bare));
  }
  for (const s of cfg.sites ?? []) {
    const c = addClient(s.client);
    c.configured = true;
    c.sites.push(s);
  }

  // ---------- containers by project, NPM, routes ----------
  const byProject = new Map();
  for (const c of ctrs) {
    const p = projectKey(c);
    if (!byProject.has(p)) byProject.set(p, []);
    byProject.get(p).push(c);
  }
  const npm = ctrs.filter(isNpm).sort((a, b) => Number(UP.has(b.state)) - Number(UP.has(a.state)))[0] ?? null;
  const npmNets = new Set((npm?.nets ?? []).map((n) => n.net));
  const resolve = (to) => {
    const t = String(to).toLowerCase();
    const cands = ctrs.filter((c) => c.name.toLowerCase() === t || (c.nets ?? []).some((n) => n.names.includes(t)));
    const score = (c) => (UP.has(c.state) ? 2 : 0) + (c.name.toLowerCase() === t || (c.nets ?? []).some((n) => npmNets.has(n.net) && n.names.includes(t)) ? 1 : 0);
    return cands.sort((a, b) => score(b) - score(a))[0] ?? null;
  };
  const routes = (snap?.routes ?? [])
    .map((r) => ({ hosts: [...new Set((r.hosts ?? []).map(bare))].filter(publicHost), to: r.to, port: r.port ?? null, ctr: isIp(r.to) ? null : resolve(r.to) }))
    .filter((r) => r.hosts.length);

  // ---------- which client each project belongs to ----------
  const siteByHost = new Map();
  for (const s of cfg.sites ?? []) for (const h of s.hosts ?? []) if (!siteByHost.has(bare(h))) siteByHost.set(bare(h), s);
  const domainOwner = new Map();
  for (const g of cfg.groups ?? []) for (const d of g.domains ?? []) domainOwner.set(bare(d), g.name);
  for (const s of cfg.sites ?? []) for (const h of s.hosts ?? []) if (!domainOwner.has(bare(h))) domainOwner.set(bare(h), s.client);
  const cfgOwner = new Map();
  for (const g of cfg.groups ?? []) for (const p of g.projects ?? []) if (!cfgOwner.has(p)) cfgOwner.set(p, g.name);
  const over = decisions?.clientAssign ?? {};
  const configuredNames = [...clients.values()].map((c) => c.name);

  const owner = new Map(); // project -> client
  const unassigned = [];
  for (const [p, cs] of byProject) {
    const mine = over[p]?.client;
    const b = builtin(cs);
    const hosts = routes.filter((r) => r.ctr && projectKey(r.ctr) === p).flatMap((r) => r.hosts);
    let pick = null;
    if (typeof mine === 'string' && mine.trim()) pick = { name: mine.trim(), how: 'you' };
    else if (cfgOwner.has(p)) pick = { name: cfgOwner.get(p), how: 'config' };
    else if (b) pick = { name: b.name, how: 'auto', kind: b.kind, icon: b.icon };
    else {
      const byDomain = hosts.map((h) => domainOwner.get(h)).find(Boolean);
      const byName = byDomain ? null : nameMatch(p, configuredNames);
      if (byDomain) pick = { name: byDomain, how: 'auto' };
      else if (byName) pick = { name: byName, how: 'auto' };
      else if (!ID24.test(p)) pick = { name: titleCase(p), how: 'auto', kind: cs.some((c) => GAME_IMAGE.test(c.image ?? '')) ? 'game' : 'client' };
    }
    if (!pick) {
      unassigned.push(p);
      continue;
    }
    const existed = clients.has(pick.name.toLowerCase());
    const c = addClient(pick.name, pick.kind ?? 'client', pick.icon ?? null);
    if (!existed && pick.kind) c.kind = pick.kind;
    if (pick.icon && !c.icon) c.icon = pick.icon;
    c.projects.push(p);
    c.how[p] = pick.how;
    owner.set(p, c);
  }
  const clientOf = (ctr) => owner.get(projectKey(ctr)) ?? null;

  // ---------- shared lookups ----------
  const clashes = nameClashes(ctrs);
  const tlsByHost = new Map();
  for (const x of expiry?.tls ?? []) tlsByHost.set(bare(x.host), x);
  const regByDomain = new Map();
  for (const x of expiry?.domains ?? []) regByDomain.set(bare(x.domain), x);
  const daysTo = (iso) => {
    const t = iso ? Date.parse(iso) : NaN;
    return Number.isFinite(t) ? Math.floor((t - now) / DAY) : null;
  };
  const certWarn = expiry?.certWarnDays ?? 14;
  const domainWarn = expiry?.domainWarnDays ?? 30;
  const open = findings.filter((f) => f.sev !== 'confirm');
  const coolifyCtr = ctrs.find((c) => c.name === 'coolify');
  const coolifyRoute = coolifyCtr ? routes.find((r) => r.ctr === coolifyCtr) : null;
  const coolifyUrl = coolifyRoute ? `https://${coolifyRoute.hosts[0]}` : null;

  const avatar = (c) => ({ hue: hue(c.name), initials: initials(c.name), icon: c.icon ?? (c.kind === 'game' ? 'gamepad-2' : c.kind === 'infra' ? 'server' : null) });

  function depsOf(c) {
    const mates = byProject.get(projectKey(c)) ?? [];
    const out = [];
    const push = (to, label, clash = null) => {
      if (!to || to === c) return;
      const e = out.find((x) => x.to === to);
      if (e) {
        if (clash) Object.assign(e, { warn: true, clash, label: clash.name });
        return;
      }
      out.push({ to, label, warn: Boolean(clash), clash });
    };
    for (const r of c.refs ?? []) {
      const to = mates.find((o) => o !== c && (o.name.toLowerCase() === r || (o.nets ?? []).some((n) => n.names.includes(r) && onNet(c, n.net))));
      // env that names the container itself ("pg-<coolify id>") or a prefixed alias ("shop-platform-postgres")
      // reads better as the service's name
      const svc = to && serviceName(to).toLowerCase();
      push(to, to && (to.name.toLowerCase() === r || r.endsWith(`-${svc}`)) ? serviceName(to) : r);
    }
    for (const x of clashes) if (x.atRisk.some((a) => a.name === c.name)) push(mates.find((o) => o !== c && (o.nets ?? []).some((n) => n.names.includes(x.name))), x.name, x);
    return out;
  }
  // Other clients that also answer to a clashing name. `mine` is the client looking, left out of its own list.
  const holderGhosts = (x, mine = null) => {
    const seen = new Set();
    const out = [];
    for (const h of x.holders) {
      const hc = owner.get(h.project || h.name);
      if (mine && hc === mine) continue;
      const name = hc?.name ?? (h.project === 'source' ? 'Coolify' : h.project ?? h.label);
      const k = `${name} ${serviceName(h)}`;
      if (seen.has(k)) continue;
      seen.add(k);
      out.push({ client: name, slug: hc ? slugify(hc.name) : null, svc: serviceName(h), hue: hue(name), initials: initials(name) });
    }
    return out.slice(0, 4);
  };
  const ctrNode = (c, front = false) => ({
    kind: 'ctr',
    name: c.name,
    svc: serviceName(c),
    state: c.state,
    startedAt: c.startedAt ?? null,
    icon: role(c).icon,
    net: front ? ((c.nets ?? []).map((n) => n.net).find((n) => npmNets.has(n)) ?? null) : null,
  });
  const domainNode = (h) => {
    const s = siteByHost.get(h);
    const r = s && !s.paused ? rows24.get(s.id) : null;
    return { kind: 'domain', name: h, watched: Boolean(r), siteId: r ? s.id : null, status: r ? r.status : null, lastMs: r ? r.lastMs : null };
  };

  // ---------- per client ----------
  const list = [];
  for (const c of clients.values()) {
    const cs = c.projects.flatMap((p) => byProject.get(p) ?? []);
    const names = new Set(cs.map((x) => x.name));
    const myRoutes = routes.filter((r) => (r.ctr ? names.has(r.ctr.name) : r.hosts.some((h) => c.cfgDomains.includes(h))));
    const siteList = c.sites.filter((s) => !s.paused);
    const siteIds = new Set(siteList.map((s) => s.id));

    // domains: routed, configured, and the hosts of its sites
    const domainSet = new Map();
    const addDomain = (h, to = null) => {
      if (!publicHost(h)) return;
      const d = domainSet.get(h) ?? { ...domainNode(h), to: [] };
      if (to && !d.to.includes(to)) d.to.push(to);
      domainSet.set(h, d);
    };
    for (const r of myRoutes) for (const h of r.hosts) addDomain(h, r.ctr ? serviceName(r.ctr) : isIp(r.to) ? `this server · port ${r.port ?? '?'}` : `${r.to} (not running)`);
    for (const h of c.cfgDomains) addDomain(h);
    for (const s of siteList) for (const h of s.hosts ?? []) addDomain(bare(h));
    for (const d of domainSet.values()) {
      const tls = tlsByHost.get(d.name);
      d.cert = tls ? { days: daysTo(tls.validTo), issuer: tls.issuer ?? null } : null;
    }
    const domains = [...domainSet.values()].sort((a, b) => Number(b.watched) - Number(a.watched) || a.name.length - b.name.length || a.name.localeCompare(b.name));

    // sites, uptime and response
    const sites = siteList.map((s) => {
      const r30 = rows30.get(s.id);
      const r24 = rows24.get(s.id);
      return {
        id: s.id,
        name: s.name,
        host: bare(s.hosts?.[0] ?? s.name),
        pages: s.pages ?? s.hosts?.length ?? 1,
        up30: r30?.uptimePct ?? null,
        checks30: r30?.checks ?? 0,
        p50_30: r30?.p50Ms ?? null,
        up24: r24?.uptimePct ?? null,
        p50: r24?.p50Ms ?? null,
        lastMs: r24?.lastMs ?? null,
        status: r24?.status ?? 'unknown',
        down: Boolean(r24?.down),
        slow: Boolean(r24?.slow),
      };
    });
    const weighted = (key, checksKey) => {
      let ok = 0;
      let n = 0;
      for (const s of sites) {
        if (s[key] == null) continue;
        const k = checksKey ? s[checksKey] || 1 : 1;
        ok += s[key] * k;
        n += k;
      }
      return n ? Math.round((ok / n) * 100) / 100 : null;
    };
    let bars24 = null;
    const barRows = siteList.map((s) => rows24.get(s.id)?.bars).filter(Boolean);
    if (barRows.length) {
      const rank = { dn: 3, sl: 2, ok: 1, nd: 0 };
      const n = barRows[0].length;
      const worst = Array.from({ length: n }, (_, i) => barRows.map((b) => b[i] ?? 'nd').sort((a, b) => rank[b] - rank[a])[0]);
      bars24 = [];
      for (let i = 0; i < n; i += 2) bars24.push([worst[i], worst[i + 1] ?? 'nd'].sort((a, b) => rank[b] - rank[a])[0]);
    }

    // expiry: certificates of its site hosts, registrations of its sites' domains
    let cert = null;
    for (const s of siteList)
      for (const h of s.hosts ?? []) {
        const x = tlsByHost.get(bare(h));
        const days = x ? daysTo(x.validTo) : null;
        if (days != null && (!cert || days < cert.days)) cert = { days, host: bare(h), issuer: x.issuer ?? null };
      }
    let reg = null;
    for (const d of new Set([...siteList.map((s) => s.domain).filter(Boolean), ...c.cfgDomains])) {
      const x = regByDomain.get(bare(d));
      const days = x ? daysTo(x.expiresAt) : null;
      if (days != null && (!reg || days < reg.days)) reg = { days, domain: bare(d), registrar: x.registrar ?? null, expiresAt: x.expiresAt };
    }

    // findings and reasons
    const reasons = [];
    const keys = [];
    for (const f of open) {
      let m = /^ctr:(restart|unhealthy):(.+)$/.exec(f.key);
      if (m && names.has(m[2])) {
        const x = cs.find((y) => y.name === m[2]);
        keys.push(f.key);
        reasons.push({ tone: m[1] === 'restart' ? 'serious' : 'warn', text: m[1] === 'restart' ? `${serviceName(x)} keeps restarting` : `${serviceName(x)} health check failing`, key: f.key });
        continue;
      }
      m = /^ctrname:([^:]+):(.+)$/.exec(f.key);
      if (m) {
        const x = clashes.find((y) => y.net === m[1] && y.name === m[2]);
        if (x && x.atRisk.some((a) => names.has(a.name))) {
          keys.push(f.key);
          reasons.push({ tone: f.sev === 'serious' ? 'serious' : 'warn', text: `"${x.name}" shared on ${x.net}`, key: f.key });
        }
        continue;
      }
      m = /^site:down:(.+)$/.exec(f.key);
      if (m && siteIds.has(m[1])) {
        keys.push(f.key);
        reasons.push({ tone: 'crit', text: `${siteList.find((s) => s.id === m[1]).name} is down`, key: f.key });
      }
    }
    for (const s of sites) if (s.slow && !s.down) reasons.push({ tone: 'warn', text: `${s.name} is slow` });
    if (cert && cert.days <= certWarn) reasons.push({ tone: cert.days < 0 ? 'crit' : 'warn', text: cert.days < 0 ? 'Certificate expired' : `Certificate ends in ${cert.days} day${cert.days === 1 ? '' : 's'}` });
    if (reg && reg.days <= domainWarn) reasons.push({ tone: reg.days < 0 ? 'crit' : 'warn', text: reg.days < 0 ? 'Domain registration expired' : `Domain renews in ${reg.days} day${reg.days === 1 ? '' : 's'}` });
    reasons.sort((a, b) => TONE_RANK[a.tone] - TONE_RANK[b.tone]);
    const tone = reasons[0]?.tone ?? 'good';

    // how a visit reaches it: one path per front container
    const fronts = new Map();
    for (const r of myRoutes) {
      const k = r.ctr ? r.ctr.name : `${r.to}:${r.port}`;
      const f = fronts.get(k) ?? { route: r, hosts: [] };
      for (const h of r.hosts) if (!f.hosts.includes(h)) f.hosts.push(h);
      fronts.set(k, f);
    }
    const paths = [...fronts.values()]
      .map(({ route, hosts }) => {
        const cols = [hosts.slice(0, 3).map(domainNode)];
        const links = [{ label: 'NPM', warn: false, ghosts: [] }];
        if (!route.ctr) {
          cols.push([isIp(route.to) ? { kind: 'host', name: 'This server', svc: 'This server', state: 'r', startedAt: null, icon: 'server', net: null, port: route.port } : { kind: 'missing', name: route.to, svc: route.to, state: 'e', startedAt: null, icon: 'box', net: null, port: route.port }]);
          return { cols, links, watched: cols[0].some((d) => d.watched) };
        }
        cols.push([ctrNode(route.ctr, true)]);
        let frontier = [route.ctr];
        const seen = new Set(frontier);
        for (let depth = 0; depth < 2 && frontier.length; depth++) {
          const next = [];
          const edges = [];
          for (const x of frontier)
            for (const e of depsOf(x)) {
              edges.push(e);
              if (!seen.has(e.to)) {
                seen.add(e.to);
                next.push(e.to);
              }
            }
          if (!next.length) break;
          cols.push(next.slice(0, 3).map((x) => ctrNode(x)));
          const w = edges.find((e) => e.warn);
          links.push({
            label: w ? `"${w.clash.name}"` : [...new Set(edges.map((e) => e.label))].slice(0, 2).join(', '),
            warn: Boolean(w),
            ghosts: w ? holderGhosts(w.clash, c) : [],
          });
          frontier = next;
        }
        return { cols, links, watched: cols[0].some((d) => d.watched) };
      })
      .sort((a, b) => Number(b.watched) - Number(a.watched))
      .slice(0, 3);

    const clashNotes = clashes
      .filter((x) => x.atRisk.some((a) => names.has(a.name)))
      .map((x) => ({
        name: x.name,
        net: x.net,
        front: serviceName(x.atRisk.find((a) => names.has(a.name))),
        down: x.atRisk.some((a) => names.has(a.name) && !a.ownUp),
        holders: holderGhosts(x, c).map((g) => g.client),
      }));

    // services
    const routedTo = new Map();
    for (const r of myRoutes) if (r.ctr) routedTo.set(r.ctr.name, [...(routedTo.get(r.ctr.name) ?? []), ...r.hosts]);
    const services = cs
      .map((x) => ({
        id: x.id,
        name: x.name,
        svc: serviceName(x),
        label: x.label,
        project: x.project ?? null,
        state: x.state,
        health: x.health ?? null,
        check: x.healthOutput ? x.healthOutput.split('\n')[0].slice(0, 120) : null,
        startedAt: x.startedAt ?? null,
        created: x.created ?? null,
        restartCount: x.restartCount ?? 0,
        exitCode: x.exitCode ?? null,
        image: String(x.image ?? '').split('/').pop().slice(0, 60),
        ports: [...new Set((x.ports ?? []).map((p) => p.port))].sort((a, b) => a - b),
        onProxy: (x.nets ?? []).some((n) => npmNets.has(n.net)) && x !== npm,
        routes: [...new Set(routedTo.get(x.name) ?? [])],
        ...role(x),
      }))
      .sort((a, b) => b.routes.length - a.routes.length || Number(a.state === 'e') - Number(b.state === 'e') || a.svc.localeCompare(b.svc));
    const ports = [...new Set(services.flatMap((s) => s.ports))].sort((a, b) => a - b);

    // activity: what the feed says about its containers, sites and projects, plus older deploys and restarts
    const labels = cs.map((x) => x.label).filter((l) => l && l.length >= 6);
    const mine = activity.filter((a) => {
      if ((a.ctrs ?? []).some((n) => names.has(n))) return true;
      if (a.siteId && siteIds.has(a.siteId)) return true;
      if (a.project && c.projects.includes(a.project)) return true;
      if (a.client && String(a.client).toLowerCase() === c.name.toLowerCase()) return true;
      if (a.ctrs || a.siteId || a.project) return false;
      const t = String(a.title ?? '');
      if (a.area === 'Sites') return siteList.some((s) => t.startsWith(`${s.name} `));
      if (a.area === 'Dedi') return c.projects.some((p) => t === `Deployed ${p}`) || labels.some((l) => t.startsWith(`${l} `));
      return false;
    });
    const near = (t, name, ms) => mine.some((a) => Math.abs(a.t - t) < ms && (a.ctrs ?? []).includes(name));
    const synthetic = [];
    const created = cs.filter((x) => x.created && now - x.created < 30 * DAY && !near(x.created, x.name, 15 * 60_000)).sort((a, b) => a.created - b.created);
    for (let i = 0; i < created.length; ) {
      let j = i + 1;
      while (j < created.length && created[j].created - created[i].created < 10 * 60_000) j++;
      const group = created.slice(i, j);
      synthetic.push({ t: group.at(-1).created, kind: 'info', title: group.length > 1 ? `Deployed ${group.length} services` : `Deployed ${serviceName(group[0])}`, detail: group.length > 1 ? group.map(serviceName).slice(0, 4).join(', ') : 'Container created', synthetic: true });
      i = j;
    }
    for (const x of cs)
      if (x.startedAt && x.created && x.startedAt - x.created > 5 * 60_000 && now - x.startedAt < 30 * DAY && !near(x.startedAt, x.name, 5 * 60_000))
        synthetic.push({ t: x.startedAt, kind: 'plain', title: `${serviceName(x)} restarted`, detail: x.restartCount ? `${x.restartCount.toLocaleString('en-US')} restart${x.restartCount === 1 ? '' : 's'} in total` : 'Started again', synthetic: true });
    const feed = [];
    for (const a of [...mine, ...synthetic].sort((x, y) => y.t - x.t)) {
      const last = feed.at(-1);
      if (last && last.title === a.title) {
        last.n++;
        last.from = a.t;
        continue;
      }
      if (feed.length >= 8) break;
      feed.push({ t: a.t, kind: a.kind ?? 'plain', title: a.title, detail: a.detail ?? '', n: 1, from: a.t });
    }

    const r24s = sites.filter((s) => s.p50 != null);
    list.push({
      slug: slugify(c.name),
      name: c.name,
      kind: c.kind,
      ...avatar(c),
      configured: c.configured,
      tone,
      reasons,
      findings: keys,
      projects: c.projects.map((p) => ({ name: p, how: c.how[p], services: (byProject.get(p) ?? []).length, coolify: (byProject.get(p) ?? []).some((x) => /-[a-z0-9]{24}(?:-|$)|^[a-z0-9]{24}-/.test(x.name)) })),
      domains,
      watched: domains.filter((d) => d.watched).length,
      sites,
      up30: weighted('up30', 'checks30'),
      up24: weighted('up24'),
      p50: median(r24s.map((s) => s.p50)),
      lastMs: sites.find((s) => s.lastMs != null)?.lastMs ?? null,
      bars24,
      cert,
      reg,
      services,
      ports,
      routesN: c.kind === 'infra' && c.icon === 'signpost' ? routes.length : null,
      paths,
      clashes: clashNotes,
      activity: feed,
    });
  }

  list.sort((a, b) => KIND_RANK[a.kind] - KIND_RANK[b.kind] || TONE_RANK[a.tone] - TONE_RANK[b.tone] || a.name.localeCompare(b.name));
  // Slugs must be unique for the #clients/<slug> links
  const used = new Set();
  for (const c of list) {
    let s = c.slug;
    for (let i = 2; used.has(s); i++) s = `${c.slug}-${i}`;
    used.add(s);
    c.slug = s;
  }

  // ---------- unassigned projects, with a guess ----------
  const clientDomains = list.map((c) => ({ name: c.name, domains: c.domains.map((d) => d.name) }));
  const ua = unassigned.map((p) => {
    const cs = byProject.get(p) ?? [];
    const hosts = [...new Set(routes.filter((r) => r.ctr && projectKey(r.ctr) === p).flatMap((r) => r.hosts))];
    const label = cs.map((x) => x.label).find((l) => l && !ID24.test(l.split(' ')[0])) ?? cs[0]?.name ?? p;
    // A name in the resource or the subdomain ("allfavor.example.io") beats the domain it sits under
    const names = list.filter((c) => c.kind !== 'infra').map((c) => c.name);
    let guess = nameMatch(label, names);
    for (const h of hosts) if (!guess && h.split('.').length > 2) guess = nameMatch(h.split('.')[0], names);
    for (const h of hosts) if (!guess) guess = clientDomains.find((c) => c.domains.some((d) => h === d || h.endsWith(`.${d}`) || d.endsWith(`.${h}`)))?.name ?? null;
    return { project: p, label, services: cs.length, domains: hosts, guess };
  });

  // ---------- totals ----------
  const allDomains = new Map();
  for (const c of list) for (const d of c.domains) allDomains.set(d.name, allDomains.get(d.name) || d.watched);
  let ok = 0;
  let n = 0;
  for (const r of rows30.values()) {
    if (r.uptimePct == null || !r.checks) continue;
    ok += r.uptimePct * r.checks;
    n += r.checks;
  }
  const withUp = list.filter((c) => c.up30 != null).sort((a, b) => a.up30 - b.up30);
  let renewal = null;
  for (const x of expiry?.domains ?? []) {
    const days = daysTo(x.expiresAt);
    if (days == null || (renewal && days >= renewal.days)) continue;
    const who = list.find((c) => c.reg?.domain === bare(x.domain)) ?? list.find((c) => c.domains.some((d) => d.name === bare(x.domain)));
    renewal = { days, domain: bare(x.domain), registrar: x.registrar ?? null, client: who?.name ?? null, slug: who?.slug ?? null };
  }
  return {
    list,
    unassigned: ua,
    names: list.filter((c) => c.kind !== 'infra').map((c) => c.name),
    coolifyUrl,
    checkedDay: expiry?.day ?? null,
    certWarnDays: certWarn,
    domainWarnDays: domainWarn,
    kpis: {
      clients: list.filter((c) => c.kind === 'client').length,
      games: list.filter((c) => c.kind === 'game').length,
      infra: list.filter((c) => c.kind === 'infra').length,
      needLook: list.filter((c) => c.kind === 'client' && c.tone !== 'good').length,
      domains: allDomains.size,
      watched: [...allDomains.values()].filter(Boolean).length,
      uptime30: n ? Math.round((ok / n) * 100) / 100 : null,
      lowest: withUp.length > 1 ? { name: withUp[0].name, slug: withUp[0].slug, pct: withUp[0].up30 } : null,
      renewal,
    },
  };
}
