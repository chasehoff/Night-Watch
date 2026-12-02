/**
 * Cross-client DNS name clashes on shared Docker networks.
 *
 * Docker's DNS answers a name with the containers that hold it on any network the asker is on.
 * Client front ends join a shared network (the reverse proxy's) next to other clients' containers,
 * and compose services there get generic names like "api". When a front end's own "api" is down,
 * or only on a network the front end isn't on, "api" answers with another client's container,
 * and nginx keeps that answer until it restarts.
 *
 * Pure: takes the collector's container rows ({ name, label, project, state, nets, refs }).
 */

const UP = new Set(['r', 'h', 'u', 's']); // running: Docker's DNS only answers for these
const owner = (c) => c.project || c.name;
const onNet = (c, net) => (c.nets ?? []).some((n) => n.net === net);
const brief = (c) => ({ name: c.name, label: c.label ?? c.name, project: c.project ?? null });

/**
 * @returns [{ net, name, holders: [{ name, label, project }], atRisk: [{ name, label, project, uses, ownUp }] }]
 *   holders  running containers from other projects that answer to `name` on `net`
 *   atRisk   containers on `net` that want their own project's `name` from off `net` (or point at it in env)
 *   uses     the container's env points at `name`
 *   ownUp    its own project's `name` is running on a network it shares, so lookups can still find it
 */
export function nameClashes(containers = []) {
  const live = containers.filter((c) => c.state !== 'e');
  const holdsAny = (c, name) => (c.nets ?? []).some((n) => n.names.includes(name));
  const shareNet = (a, b) => (a.nets ?? []).some((n) => onNet(b, n.net));
  // A container wants `name` when its env points at it, or when a project-mate it shares a network with
  // answers to `name` off this network: the front end joined the shared network for the proxy and its
  // backend didn't (the foam case). Not when its own `name` sits on the shared network too (two public
  // services side by side), and not when its env reaches that service by a unique name instead.
  const wants = (c, net, name) => {
    const refs = c.refs ?? [];
    if (refs.includes(name)) return true;
    const own = containers.filter((o) => o !== c && owner(o) === owner(c) && holdsAny(o, name) && shareNet(o, c));
    if (!own.length || own.some((o) => o.nets.some((n) => n.net === net && n.names.includes(name)))) return false;
    const otherNames = new Set(own.flatMap((o) => [o.name.toLowerCase(), ...o.nets.flatMap((n) => n.names)]));
    return !refs.some((r) => r !== name && otherNames.has(r));
  };
  // net -> name -> running holders
  const held = new Map();
  for (const c of containers) {
    if (!UP.has(c.state)) continue;
    for (const { net, names } of c.nets ?? []) {
      const byName = held.get(net) ?? new Map();
      for (const x of names) byName.set(x, [...(byName.get(x) ?? []), c]);
      held.set(net, byName);
    }
  }

  const out = [];
  for (const [net, byName] of held) {
    for (const [name, hs] of byName) {
      const atRisk = [];
      const foreignHolders = new Set();
      for (const c of live) {
        if (!onNet(c, net) || holdsAny(c, name) || !wants(c, net, name)) continue;
        const uses = (c.refs ?? []).includes(name);
        const foreign = hs.filter((h) => owner(h) !== owner(c));
        if (!foreign.length) continue;
        for (const h of foreign) foreignHolders.add(h);
        const ownUp = containers.some((o) => o !== c && owner(o) === owner(c) && UP.has(o.state) && (o.nets ?? []).some((n) => n.names.includes(name) && onNet(c, n.net)));
        atRisk.push({ ...brief(c), uses, ownUp });
      }
      if (!atRisk.length) continue;
      out.push({
        net,
        name,
        holders: [...foreignHolders].map(brief).sort((a, b) => a.label.localeCompare(b.label)),
        atRisk: atRisk.sort((a, b) => a.label.localeCompare(b.label)),
      });
    }
  }
  return out.sort((a, b) => a.net.localeCompare(b.net) || a.name.localeCompare(b.name));
}
