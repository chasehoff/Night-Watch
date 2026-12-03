// Pure: what changed on the dedi between two collector runs, as activity-feed entries.
// kind is the dot colour: crit, warn, good, info (blue) or plain.

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/**
 * `noted` ({ containerName: t }) remembers when a restart was last written for each container; it is updated
 * in place so the caller can keep it between runs. A container in a restart loop gets one entry an hour.
 */
export function diffActivity(prev, cur, { now = Date.now(), noted = {}, quietMs = 3600_000 } = {}) {
  const out = [];
  for (const [k, t] of Object.entries(noted)) if (now - t > quietMs) delete noted[k];
  if (!prev || !cur) return out;
  const pc = new Map((prev.docker?.containers ?? []).map((c) => [c.name, c]));
  const cc = new Map((cur.docker?.containers ?? []).map((c) => [c.name, c]));

  // Deploys: containers that appeared, grouped by project
  const added = [...cc.values()].filter((c) => !pc.has(c.name));
  const removed = [...pc.values()].filter((c) => !cc.has(c.name));
  const groups = new Map();
  for (const c of added) {
    const k = c.project ?? c.label;
    groups.set(k, [...(groups.get(k) ?? []), c]);
  }
  for (const [project, cs] of groups) {
    const replaced = removed.filter((r) => (r.project ?? r.label) === project).length;
    out.push({
      t: now,
      kind: 'info',
      title: cs.length > 1 || replaced ? `Deployed ${project}` : `${cs[0].label} started`,
      detail: `${replaced ? `${plural(replaced, 'container')} replaced` : `${plural(cs.length, 'container')} started`} · Dedi`,
      area: 'Dedi',
      ctrs: cs.map((c) => c.name).slice(0, 20),
    });
  }
  const goneProjects = new Set(added.map((c) => c.project ?? c.label));
  const stopped = removed.filter((r) => !goneProjects.has(r.project ?? r.label));
  if (stopped.length) out.push({ t: now, kind: 'plain', title: stopped.length === 1 ? `${stopped[0].label} removed` : `${plural(stopped.length, 'container')} removed`, detail: `${stopped.slice(0, 3).map((c) => c.name).join(', ')} · Dedi`, area: 'Dedi', ctrs: stopped.map((c) => c.name).slice(0, 20) });

  for (const [name, c] of cc) {
    const p = pc.get(name);
    if (!p) continue;
    if (c.restartCount > p.restartCount || (c.startedAt && p.startedAt && c.startedAt > p.startedAt)) {
      if (noted[name]) continue;
      noted[name] = now;
      const looping = c.state === 'x';
      out.push({ t: now, kind: 'crit', title: looping ? `${c.label} keeps restarting` : `${c.label} restarted`, detail: `${looping ? `${plural(c.restartCount - p.restartCount || 1, 'restart')} this minute${c.exitCode != null ? ` · exit code ${c.exitCode}` : ''}` : c.exitCode ? `Exit code ${c.exitCode}` : c.state === 's' ? 'Health check starting' : 'Running again'} · Dedi`, area: 'Dedi', ctrs: [name] });
    } else if (c.state === 'u' && p.state !== 'u') {
      out.push({ t: now, kind: 'warn', title: `${c.label} became unhealthy`, detail: `${(c.healthOutput ?? 'Health check failing').split('\n')[0].slice(0, 100)} · Dedi`, area: 'Dedi', ctrs: [name] });
    } else if (c.state === 'h' && (p.state === 'u' || p.state === 'x')) {
      out.push({ t: now, kind: 'good', title: `${c.label} is healthy again`, detail: 'Dedi', area: 'Dedi', ctrs: [name] });
    }
  }

  const pu = prev.security?.updates;
  const cu = cur.security?.updates;
  if (pu && cu && cu.security > pu.security) out.push({ t: now, kind: 'warn', title: `${plural(cu.security - pu.security, 'new security update')}`, detail: `${cu.security} waiting in total · Dedi`, area: 'Dedi' });
  if (pu && cu && cu.security === 0 && pu.security > 0) out.push({ t: now, kind: 'good', title: 'Security updates installed', detail: 'Dedi', area: 'Dedi' });
  if (cur.security?.reboot?.required && !prev.security?.reboot?.required) out.push({ t: now, kind: 'warn', title: 'Reboot needed', detail: 'To finish installing updates · Dedi', area: 'Dedi' });
  if (cur.system?.info?.uptimeS && prev.system?.info?.uptimeS && cur.system.info.uptimeS < prev.system.info.uptimeS) out.push({ t: now, kind: 'warn', title: 'The dedi rebooted', detail: 'Dedi', area: 'Dedi' });
  return out;
}

/**
 * Activity entries for accepted SSH logins from outside Docker. Logins by the same user from the same IP
 * less than an hour apart fold into one entry, so a busy session doesn't flood the feed.
 */
export function loginActivity(logins, { containerIps = new Set(), homeIp = null, gapMs = 3600_000 } = {}) {
  const groups = [];
  const open = new Map();
  for (const l of [...logins].sort((x, y) => x.t - y.t)) {
    if (containerIps.has(l.ip)) continue;
    const k = `${l.user} ${l.ip}`;
    const g = open.get(k);
    if (g && l.t - g.t < gapMs) {
      g.t = l.t;
      g.n++;
    } else {
      const ng = { t: l.t, n: 1, user: l.user, ip: l.ip };
      groups.push(ng);
      open.set(k, ng);
    }
  }
  return groups.map((g) => ({
    t: g.t,
    kind: 'plain',
    title: `${g.user} logged in over SSH`,
    detail: `${g.ip}${g.ip === homeIp ? ' (home)' : ''}${g.n > 1 ? ` · ${g.n} sessions` : ''} · Dedi`,
    area: 'Dedi',
  }));
}
