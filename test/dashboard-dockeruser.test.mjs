// Dashboard: reading the DOCKER-USER chain to tell which Docker-published ports the internet can reach.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { tokenize, parseIptablesRules, parseRule, reachableChains, cidrContains, dockerUserVerdict } from '../dashboard/lib/dockeruser.mjs';
import { exposure, computeFindings } from '../dashboard/lib/findings.mjs';

const NOW = Date.UTC(2026, 5, 15, 12, 0, 30);
const WAN = 'enp38s0';
const HOST = '203.0.113.10';
const HOME = '198.51.100.7';

// Same shape as a real host: Docker's own chains, UFW's, and an admin chain hung off DOCKER-USER for the WAN.
const IPTABLES_S = `-P INPUT DROP
-P FORWARD DROP
-P OUTPUT ACCEPT
-N DOCKER
-N DOCKER-FORWARD
-N DOCKER-USER
-N EDGE-IN
-N ufw-user-input
-A FORWARD -j DOCKER-USER
-A FORWARD -j DOCKER-FORWARD
-A DOCKER-USER -i ${WAN} -j EDGE-IN
-A EDGE-IN -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A EDGE-IN -p tcp -m conntrack --ctorigdstport 8000 -j DROP
-A EDGE-IN -s ${HOME}/32 -j RETURN
-A EDGE-IN -p tcp -m conntrack --ctorigdst ${HOST} --ctorigdstport 25565 -m comment --comment "java public" -j RETURN
-A EDGE-IN -p udp -m conntrack --ctorigdst ${HOST} --ctorigdstport 19132 -m comment --comment bedrock-private -j DROP
-A EDGE-IN -p tcp -m conntrack --ctorigdstport 80 -j RETURN
-A EDGE-IN -p tcp -m conntrack --ctorigdstport 443 -j RETURN
-A EDGE-IN -p tcp -m tcp --dport 25565 -m conntrack --ctorigdst ${HOST} --ctorigdstport 25566 -m comment --comment minecraft-vanilla -j RETURN
-A EDGE-IN -p tcp -j DROP
-A EDGE-IN -j RETURN
-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
`;

const du = (chains = reachableChains(parseIptablesRules(IPTABLES_S)), over = {}) => ({ wanIf: WAN, v4: { ips: [HOST], chains }, v6: { ips: [], chains: null }, ...over });
const verdict = (port, over = {}, rules = du()) => dockerUserVerdict(rules, { proto: 'tcp', port, to: port, addrs: ['0.0.0.0', '::'], ...over });

test('tokenize keeps quoted comments in one piece', () => {
  assert.deepEqual(tokenize('-p tcp -m comment --comment "java \\"public\\" port" -j RETURN'), ['-p', 'tcp', '-m', 'comment', '--comment', 'java "public" port', '-j', 'RETURN']);
});

test('parseIptablesRules and reachableChains keep DOCKER-USER and what it jumps to', () => {
  const all = parseIptablesRules(IPTABLES_S);
  assert.equal(all['EDGE-IN'].length, 10);
  assert.deepEqual(all.DOCKER, []);
  assert.deepEqual(Object.keys(reachableChains(all)).sort(), ['DOCKER-USER', 'EDGE-IN']);
  assert.equal(reachableChains({ FORWARD: [] }), null);

  const r = parseRule('! -s 10.0.0.0/8 -p tcp -m conntrack --ctorigdstport 25566 -m comment --comment "a b" -j REJECT --reject-with icmp-port-unreachable');
  assert.deepEqual(r.matches[0], { k: 'src', neg: true, v: '10.0.0.0/8' });
  assert.equal(r.target, 'REJECT');
  assert.equal(r.comment, 'a b');
  assert.deepEqual(r.unknown, []);
  assert.deepEqual(parseRule('-m set --match-set admins src -j ACCEPT').unknown, ['-m set', '--match-set', 'admins', 'src']);
});

test('cidrContains', () => {
  assert.equal(cidrContains('10.0.0.0/8', '10.2.3.4'), true);
  assert.equal(cidrContains('10.0.0.0/8', '11.2.3.4'), false);
  assert.equal(cidrContains(`${HOME}/32`, HOME), true);
  assert.equal(cidrContains(HOST, HOST), true);
  assert.equal(cidrContains('0.0.0.0/0', '8.8.8.8'), true);
  assert.equal(cidrContains('::/0', '2001:db8::1'), true);
  assert.equal(cidrContains('2001:db8::/32', '2001:db8::1'), null);
  assert.equal(cidrContains('10.0.0.0/8', '2001:db8::1'), false);
});

test('dockerUserVerdict: a catch-all TCP drop closes unlisted ports, listed ones stay open on purpose', () => {
  assert.deepEqual(verdict(3000), { verdict: 'drop', only: [`${HOME}/32`] });
  // Dropped before the home exception, so not even home gets in.
  assert.deepEqual(verdict(8000, { to: 8080 }), { verdict: 'drop', only: [] });
  assert.equal(verdict(443).verdict, 'allow');
  // --dport is the container port after DNAT, --ctorigdstport the published one.
  assert.equal(verdict(25566, { to: 25565 }).verdict, 'allow');
  assert.equal(verdict(25566, { to: 25566 }).verdict, 'drop');
  assert.equal(verdict(25566, { to: null }).verdict, null, 'unknown container port: either outcome is possible');
  // Published on one address: --ctorigdst is that address.
  assert.equal(verdict(25565, { addrs: [HOST] }).verdict, 'allow');
  assert.equal(verdict(25565, { addrs: ['192.0.2.99'] }).verdict, 'drop');
  // UDP falls off the end with a plain RETURN: no decision, so UFW logic applies.
  assert.equal(verdict(7777, { proto: 'udp' }).verdict, null);
  assert.equal(verdict(19132, { proto: 'udp', addrs: [HOST] }).verdict, 'drop');
});

test('dockerUserVerdict stays cautious when it cannot be sure', () => {
  // No interface known: the jump on -i might not happen.
  assert.equal(verdict(3000, {}, du(undefined, { wanIf: null })).verdict, null);
  // No DOCKER-USER rules at all.
  assert.equal(dockerUserVerdict(null, { proto: 'tcp', port: 3000, addrs: ['0.0.0.0'] }), null);
  assert.equal(dockerUserVerdict({ wanIf: WAN, v4: { ips: [HOST], chains: null } }, { proto: 'tcp', port: 3000, addrs: ['0.0.0.0'] }), null);

  const withRule = (line) => {
    const chains = reachableChains(parseIptablesRules(IPTABLES_S));
    return du({ ...chains, 'EDGE-IN': [line, ...chains['EDGE-IN']] });
  };
  // An ipset allow might match anyone, so the drop further down can't be trusted.
  assert.equal(verdict(3000, {}, withRule('-m set --match-set admins src -j RETURN')).verdict, null);
  // A rate-limited drop followed by an allow could go either way.
  assert.equal(verdict(443, {}, withRule('-p tcp -m limit --limit 3/min -j DROP')).verdict, null);
  // ...but an uncertain drop in front of a certain drop is still a drop.
  assert.equal(verdict(3000, {}, withRule('-p tcp -m limit --limit 3/min -j DROP')).verdict, 'drop');
  // LOG carries on to the next rule.
  assert.equal(verdict(3000, {}, withRule('-p tcp -j LOG --log-prefix "[edge] "')).verdict, 'drop');
  // A target it doesn't model.
  assert.equal(verdict(3000, {}, withRule('-p tcp -j NFQUEUE --queue-num 1')).verdict, null);
  // A rule for the home source only is not an opening for everyone.
  assert.equal(verdict(3000, {}, withRule(`-s ${HOME}/32 -p tcp -m conntrack --ctorigdstport 3000 -j ACCEPT`)).verdict, 'drop');
  // An ACCEPT for everyone on that port is.
  assert.equal(verdict(3000, {}, withRule('-p tcp -m conntrack --ctorigdstport 3000 -j ACCEPT')).verdict, 'allow');
});

test('dockerUserVerdict: an old Docker trailing RETURN in DOCKER-USER keeps a deliberate opening', () => {
  const chains = reachableChains(parseIptablesRules(IPTABLES_S));
  const old = du({ ...chains, 'DOCKER-USER': [...chains['DOCKER-USER'], '-j RETURN'] });
  assert.equal(verdict(25566, { to: 25565 }, old).verdict, 'allow');
  assert.equal(verdict(3000, {}, old).verdict, 'drop');
});

test('dockerUserVerdict: IPv6 counts only when the host has a global IPv6 address', () => {
  const v6open = du(undefined, { v6: { ips: ['2001:db8::10'], chains: { 'DOCKER-USER': [] } } });
  assert.equal(verdict(3000, {}, v6open).verdict, null, 'dropped on IPv4, open on IPv6');
  const v6missing = du(undefined, { v6: { ips: ['2001:db8::10'], chains: null } });
  assert.equal(verdict(3000, {}, v6missing).verdict, null);
  assert.equal(verdict(3000, { addrs: ['0.0.0.0'] }, v6open).verdict, 'drop', 'not published on IPv6');
});

// ---------------------------------------------------------------- wired into findings

const ctr = (over) => ({ id: over.name, name: over.name, label: over.name, state: 'h', restartCount: 0, ports: [], ips: [], ...over });
function snapshot({ dockerUser = du() } = {}) {
  return {
    v: 1,
    t: NOW - 30_000,
    system: { info: { ip: HOST } },
    docker: {
      containers: [
        ctr({ name: 'proxy', ports: [{ ip: '0.0.0.0', port: 443, to: 443, proto: 'tcp' }] }),
        ctr({ name: 'app', ports: [{ ip: '0.0.0.0', port: 3000, to: 3000, proto: 'tcp' }, { ip: '::', port: 3000, to: 3000, proto: 'tcp' }] }),
        ctr({ name: 'coolify', label: 'coolify', ports: [{ ip: '0.0.0.0', port: 8000, to: 8080, proto: 'tcp' }] }),
        ctr({ name: 'minecraft', ports: [{ ip: '0.0.0.0', port: 25566, to: 25565, proto: 'tcp' }] }),
        ctr({ name: 'voice', ports: [{ ip: '0.0.0.0', port: 7882, to: 7882, proto: 'udp' }] }),
      ],
    },
    security: {
      firewall: { installed: true, active: true, defaultIncoming: 'deny', allow: ['22/tcp', '443/tcp'], ...(dockerUser ? { dockerUser } : {}) },
      listening: [{ proto: 'tcp', addr: '0.0.0.0', port: 22, proc: 'sshd' }],
    },
  };
}
const byPort = (ports) => Object.fromEntries(ports.map((p) => [`${p.proto}/${p.port}`, `${p.cls}${p.by ? ` (${p.by})` : ''}`]));

test('exposure: ports DOCKER-USER drops are blocked, not bypassing', () => {
  assert.deepEqual(byPort(exposure(snapshot())), {
    'tcp/22': 'allowed',
    'tcp/443': 'allowed (docker-user)',
    'tcp/3000': 'blocked (docker-user)',
    'tcp/8000': 'blocked (docker-user)',
    'tcp/25566': 'allowed (docker-user)',
    'udp/7882': 'bypass', // DOCKER-USER lets UDP fall through, UFW doesn't allow it
  });
  assert.deepEqual(exposure(snapshot()).find((p) => p.port === 3000).only, [`${HOME}/32`]);
  // Without the rules (an older collector), the old reading stands.
  assert.equal(byPort(exposure(snapshot({ dockerUser: null })))['tcp/3000'], 'bypass');
});

test('exposure: a home scan is ignored when home is let through DOCKER-USER', () => {
  const probe = { publicIp: HOME, dediScan: { t: NOW, open: [3000, 443], closed: [] } };
  const ports = exposure(snapshot(), undefined, probe);
  assert.equal(ports.find((p) => p.port === 3000).reachable, null);
  assert.equal(ports.find((p) => p.port === 443).reachable, true);
  const away = exposure(snapshot(), undefined, { ...probe, publicIp: '192.0.2.50' });
  assert.equal(away.find((p) => p.port === 3000).reachable, true);
});

test('computeFindings: only what DOCKER-USER lets through counts as bypassing the firewall', () => {
  const { findings, checks } = computeFindings({ snap: snapshot(), now: NOW });
  const f = findings.find((x) => x.key === 'ports:bypass');
  assert.deepEqual(f.alertKeys, ['port:udp:7882']);
  assert.equal(checks.find((c) => c.label.startsWith('No Docker ports')).state, 'crit');

  const tcpOnly = snapshot();
  tcpOnly.docker.containers = tcpOnly.docker.containers.filter((c) => c.name !== 'voice');
  const clean = computeFindings({ snap: tcpOnly, now: NOW });
  assert.ok(!clean.findings.some((x) => x.key === 'ports:bypass'));
  assert.equal(clean.checks.find((c) => c.label.startsWith('No Docker ports')).state, 'pass');
});
