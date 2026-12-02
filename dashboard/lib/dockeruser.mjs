// Pure: what Docker's DOCKER-USER chain does to a new connection from the internet.
// Docker forwards published ports past UFW, but every forwarded packet passes DOCKER-USER first, so rules
// there (or in chains it jumps to) are how a host firewalls its containers. The collector dumps the rules
// (`iptables -S`); this walks them for one published port as if a stranger opened a connection.
//
// It only claims a port is dropped or allowed when every reading of the rules agrees. A rule it can't
// evaluate (ipset, rate limits, an unknown target) counts as "might match", so it never hides a port that
// could be open.

const ROOT = 'DOCKER-USER';
// Targets that do something to the packet and carry on to the next rule.
const NON_TERMINAL = new Set(['LOG', 'NFLOG', 'ULOG', 'MARK', 'CONNMARK', 'TRACE', 'AUDIT', 'NOTRACK', 'CT', 'TCPMSS', 'DSCP', 'TOS', 'CLASSIFY', 'CHECKSUM']);
// Match modules whose options are read below. Any other module makes the rule uncertain.
const KNOWN_MODULES = new Set(['tcp', 'udp', 'comment', 'conntrack', 'state', 'multiport']);
const PORT_MATCHES = new Set(['dport', 'dports', 'origdport']);
const MAX_DEPTH = 8;
const MAX_STEPS = 5000;

/** Split one `iptables -S` line into words, honouring the double quotes it puts around comments. */
export function tokenize(line) {
  const out = [];
  let cur = null;
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quoted) {
      if (ch === '\\' && i + 1 < line.length) cur += line[++i];
      else if (ch === '"') quoted = false;
      else cur += ch;
    } else if (ch === '"') {
      cur = cur ?? '';
      quoted = true;
    } else if (ch === ' ' || ch === '\t') {
      if (cur !== null) out.push(cur);
      cur = null;
    } else cur = (cur ?? '') + ch;
  }
  if (cur !== null) out.push(cur);
  return out;
}

/** `iptables -S` -> { chain: [rule text without "-A chain"] } */
export function parseIptablesRules(text) {
  const chains = {};
  for (const raw of String(text ?? '').split('\n')) {
    const line = raw.trim();
    let m;
    if ((m = line.match(/^-N (\S+)$/))) chains[m[1]] = chains[m[1]] ?? [];
    else if ((m = line.match(/^-A (\S+) (.+)$/))) (chains[m[1]] = chains[m[1]] ?? []).push(m[2]);
  }
  return chains;
}

/** One rule -> { matches: [{ k, neg, v }], unknown: [option], target, goto, comment } */
export function parseRule(line) {
  const tk = tokenize(line);
  const rule = { matches: [], unknown: [], target: null, goto: false, comment: null };
  let neg = false;
  for (let i = 0; i < tk.length && !rule.target; i++) {
    const t = tk[i];
    if (t === '!') {
      neg = true;
      continue;
    }
    const add = (k) => rule.matches.push({ k, neg, v: tk[++i] ?? '' });
    switch (t) {
      case '-i': case '--in-interface': add('in'); break;
      case '-o': case '--out-interface': add('out'); break;
      case '-p': case '--protocol': case '--ctproto': add('proto'); break;
      case '-s': case '--source': case '--ctorigsrc': add('src'); break;
      case '-d': case '--destination': add('dst'); break;
      case '--dport': case '--destination-port': add('dport'); break;
      case '--dports': case '--destination-ports': add('dports'); break;
      case '--ports': add('ports'); break;
      case '--ctorigdstport': add('origdport'); break;
      case '--ctorigdst': add('origdst'); break;
      case '--ctstate': case '--state': add('state'); break;
      case '--ctdir': add('dir'); break;
      case '--syn': rule.matches.push({ k: 'syn', neg, v: '' }); break;
      case '--comment': rule.comment = tk[++i] ?? null; break;
      case '-m': case '--match': {
        const mod = tk[++i];
        if (!KNOWN_MODULES.has(mod)) rule.unknown.push(`-m ${mod}`);
        break;
      }
      case '-j': case '--jump': rule.target = tk[++i] ?? null; break;
      case '-g': case '--goto': rule.target = tk[++i] ?? null; rule.goto = true; break;
      default: rule.unknown.push(t);
    }
    neg = false;
  }
  return rule;
}

/** Keep only DOCKER-USER and the chains it reaches. Null when there is no DOCKER-USER chain. */
export function reachableChains(chains, root = ROOT) {
  if (!chains?.[root]) return null;
  const out = {};
  const queue = [root];
  while (queue.length) {
    const name = queue.shift();
    if (out[name] || !chains[name]) continue;
    out[name] = chains[name];
    for (const line of chains[name]) {
      const t = parseRule(line).target;
      if (t && chains[t] && !out[t]) queue.push(t);
    }
  }
  return out;
}

// ---------------- addresses and ports ----------------

const v4ToInt = (ip) => {
  const p = ip.split('.');
  if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || Number(x) > 255)) return null;
  return p.reduce((a, o) => a * 256 + Number(o), 0);
};
const isV6 = (ip) => ip.includes(':');
const isAny = (cidr) => /^(0\.0\.0\.0|::)\/0$/.test(cidr);

/** Is ip inside cidr? true / false, or null when it can't tell (IPv6 prefixes other than ::/0 and /128). */
export function cidrContains(cidr, ip) {
  const [base, bitsRaw] = String(cidr).split('/');
  if (isV6(base) !== isV6(ip)) return false;
  if (isV6(base)) {
    if (base === '::' && bitsRaw === '0') return true;
    if (bitsRaw === undefined || bitsRaw === '128') return base.toLowerCase() === ip.toLowerCase();
    return null;
  }
  const a = v4ToInt(base);
  const b = v4ToInt(ip);
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  if (a === null || b === null || !(bits >= 0 && bits <= 32)) return null;
  const size = 2 ** (32 - bits);
  return Math.floor(a / size) === Math.floor(b / size);
}

/** Does every / no address in the list fall in cidr? Mixed or unknown -> null. */
function allIn(cidr, ips) {
  if (isAny(cidr)) return true;
  if (!ips.length) return null;
  const r = ips.map((ip) => cidrContains(cidr, ip));
  if (r.every((x) => x === true)) return true;
  if (r.every((x) => x === false)) return false;
  return null;
}

const inPortSpec = (spec, port) =>
  String(spec)
    .split(',')
    .some((part) => {
      const [lo, hi] = part.split(':').map(Number);
      return port >= lo && port <= (Number.isFinite(hi) ? hi : lo);
    });

const PROTO = { 6: 'tcp', 17: 'udp' };
const ifaceMatches = (pattern, name) => (pattern.endsWith('+') ? name.startsWith(pattern.slice(0, -1)) : pattern === name);

// ---------------- one rule against the packet ----------------

/** true / false / null (can't tell) for one match option. The packet is a new connection from a stranger. */
function matchOne(m, pkt) {
  let r;
  switch (m.k) {
    case 'in': r = pkt.wanIf ? ifaceMatches(m.v, pkt.wanIf) : null; break;
    // It leaves on a Docker bridge, whose name the rules may or may not mention.
    case 'out': r = pkt.wanIf && ifaceMatches(m.v, pkt.wanIf) ? false : null; break;
    case 'proto': {
      const p = PROTO[m.v] ?? m.v.toLowerCase();
      r = p === 'all' || p === '0' ? true : p === pkt.proto;
      break;
    }
    // A stranger is in no particular range: only "anywhere" matches.
    case 'src': r = isAny(m.v); break;
    // After Docker's DNAT the destination is the container.
    case 'dst': r = allIn(m.v, pkt.containerIps); break;
    case 'dport': r = pkt.to == null ? null : inPortSpec(m.v, pkt.to); break;
    case 'dports': r = pkt.to == null ? null : inPortSpec(m.v, pkt.to); break;
    // --ports matches source or destination port; the source port is anything.
    case 'ports': r = pkt.to != null && inPortSpec(m.v, pkt.to) ? true : null; break;
    case 'origdport': r = inPortSpec(m.v, pkt.port); break;
    case 'origdst': r = allIn(m.v, pkt.origDst); break;
    case 'state': r = m.v.split(',').some((s) => s === 'NEW' || s === 'DNAT'); break;
    case 'dir': r = m.v.toUpperCase() === 'ORIGINAL'; break;
    case 'syn': r = pkt.proto === 'tcp'; break;
    default: r = null;
  }
  return r === null ? null : m.neg ? !r : r;
}

function matchRule(rule, pkt) {
  const results = rule.matches.map((m) => matchOne(m, pkt));
  if (results.includes(false)) return false;
  if (results.includes(null) || rule.unknown.length) return null;
  return true;
}

/** A RETURN or ACCEPT that only missed because it names particular sources: those sources get in. */
function sourceException(rule, pkt) {
  if (rule.target !== 'RETURN' && rule.target !== 'ACCEPT') return null;
  const src = rule.matches.filter((m) => m.k === 'src' && !m.neg && !isAny(m.v));
  if (!src.length || rule.unknown.length) return null;
  const others = rule.matches.filter((m) => !src.includes(m)).map((m) => matchOne(m, pkt));
  return others.includes(false) ? null : src.map((m) => m.v);
}

// ---------------- walking the chains ----------------

// An exit is { kind: 'drop' } | { kind: 'pass', specific } | { kind: 'unknown' }.
// 'pass' means the packet leaves DOCKER-USER (or is accepted) and Docker lets it through; `specific` says a
// rule naming this port let it through, which is a deliberate opening rather than the chain's default.
function runFrom(ctx, name, start, specific, depth) {
  if (++ctx.steps > MAX_STEPS) return [{ kind: 'unknown' }];
  const rules = ctx.rules(name);
  if (!rules) return [{ kind: 'unknown' }];
  for (let i = start; i < rules.length; i++) {
    const rule = rules[i];
    const m = matchRule(rule, ctx.pkt);
    if (m === false) {
      const ex = sourceException(rule, ctx.pkt);
      if (ex) ex.forEach((s) => ctx.only.add(s));
      continue;
    }
    const portSpecific = rule.matches.some((x) => PORT_MATCHES.has(x.k) && !x.neg);
    const fired = fire(ctx, rule, name, i, specific || portSpecific, specific, depth);
    if (fired === null) continue; // a target that carries on, like LOG
    if (m === true) return fired;
    return dedupe([...fired, ...runFrom(ctx, name, i + 1, specific, depth)]);
  }
  // Off the end of a chain: back to the caller, or out of DOCKER-USER to Docker's own rules.
  return [{ kind: 'return', specific }];
}

/** Exits when `rule` matches, or null when its target doesn't stop the walk. */
function fire(ctx, rule, name, i, specificIfPasses, specific, depth) {
  const t = rule.target;
  if (!t || NON_TERMINAL.has(t)) return null;
  if (t === 'DROP' || t === 'REJECT') return [{ kind: 'drop' }];
  if (t === 'ACCEPT') return [{ kind: 'pass', specific: specificIfPasses }];
  if (t === 'RETURN') return [{ kind: 'return', specific: specificIfPasses }];
  if (rule.goto || !ctx.rules(t) || depth >= MAX_DEPTH) return [{ kind: 'unknown' }];
  const out = [];
  for (const e of runFrom(ctx, t, 0, specific, depth + 1)) {
    if (e.kind === 'return') out.push(...runFrom(ctx, name, i + 1, e.specific, depth));
    else out.push(e);
  }
  return dedupe(out);
}

function dedupe(exits) {
  const seen = new Map();
  for (const e of exits) seen.set(`${e.kind}:${e.specific ?? ''}`, e);
  return [...seen.values()];
}

function evaluate(chains, pkt) {
  const parsed = new Map();
  const ctx = {
    pkt,
    steps: 0,
    only: new Set(),
    rules: (name) => {
      if (!chains?.[name]) return null;
      if (!parsed.has(name)) parsed.set(name, chains[name].map(parseRule));
      return parsed.get(name);
    },
  };
  const exits = runFrom(ctx, ROOT, 0, false, 0).map((e) => (e.kind === 'return' ? { kind: 'pass', specific: e.specific } : e));
  const kinds = new Set(exits.map((e) => (e.kind === 'pass' ? (e.specific ? 'allow' : 'pass') : e.kind)));
  const verdict = kinds.size === 1 && (kinds.has('drop') || kinds.has('allow')) ? [...kinds][0] : null;
  // Exceptions only mean something for a port that is otherwise dropped.
  return { verdict, only: verdict === 'drop' ? [...ctx.only] : [] };
}

/**
 * What DOCKER-USER does to a stranger's new connection to one published port.
 * @param du    snapshot.security.firewall.dockerUser: { wanIf, v4: { ips, chains }, v6: { ips, chains } }
 * @param port  { proto, port, to (container port), addrs (published addresses), containerIps }
 * @returns { verdict: 'drop' | 'allow' | null, only: [source ranges still let in] } or null without rules
 */
export function dockerUserVerdict(du, { proto, port, to = null, addrs = [], containerIps = [] }) {
  if (!du?.v4?.chains?.[ROOT]) return null;
  const wild4 = addrs.some((a) => a === '0.0.0.0' || a === '*');
  const wild6 = addrs.some((a) => a === '::' || a === '*');
  const results = [];
  const v4 = wild4 ? du.v4.ips ?? [] : addrs.filter((a) => !isV6(a) && a !== '*');
  if (wild4 || v4.length) {
    results.push(evaluate(du.v4.chains, { proto, port, to, wanIf: du.wanIf, origDst: v4, containerIps: containerIps.filter((ip) => !isV6(ip)) }));
  }
  // IPv6 only counts when the WAN interface has a global IPv6 address.
  const v6 = wild6 ? du.v6?.ips ?? [] : addrs.filter((a) => isV6(a));
  if (v6.length) {
    results.push(du.v6?.chains?.[ROOT] ? evaluate(du.v6.chains, { proto, port, to, wanIf: du.wanIf, origDst: v6, containerIps: containerIps.filter(isV6) }) : { verdict: null, only: [] });
  }
  if (!results.length) return null;
  const verdicts = new Set(results.map((r) => r.verdict));
  return { verdict: verdicts.size === 1 ? results[0].verdict : null, only: [...new Set(results.flatMap((r) => r.only))] };
}
