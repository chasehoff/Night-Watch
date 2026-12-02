// Dashboard: generic container names ("api") shared across clients on a shared Docker network.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { networkNames, envHosts } from '../dashboard/collector/docker.mjs';
import { nameClashes } from '../dashboard/lib/netnames.mjs';
import { computeFindings, alertCategory } from '../dashboard/lib/findings.mjs';

const NOW = Date.UTC(2026, 5, 15, 12, 0, 30);

// Two clients, each with a front end on the shared "edge" network and an "api" on its own network.
// Client "beta" also put its api on "edge", so alpha's front end can reach it as "api".
const ctr = (name, project, state, nets, refs = []) => ({ id: name, name, label: `${project} · ${name.split('-')[0]}`, project, state, nets, refs });
const fleet = ({ alphaApi = 'h', betaFrontRefs = [] } = {}) => [
  ctr('web-aaa', 'alpha', 'h', [{ net: 'alpha-net', names: ['web'] }, { net: 'edge', names: ['web'] }]),
  ctr('api-aaa', 'alpha', alphaApi, [{ net: 'alpha-net', names: ['api'] }]),
  ctr('web-bbb', 'beta', 'h', [{ net: 'beta-net', names: ['web'] }, { net: 'edge', names: ['web'] }], betaFrontRefs),
  ctr('api-bbb', 'beta', 'h', [{ net: 'beta-net', names: ['api'] }, { net: 'edge', names: ['api'] }]),
  ctr('proxy-1', 'npm', 'h', [{ net: 'edge', names: ['proxy'] }]),
];
const snap = (containers) => ({ t: NOW, docker: { containers } });

test('networkNames: keeps aliases and DNS names, drops the container name and ids', () => {
  const ins = {
    NetworkSettings: {
      Networks: {
        bridge: { Aliases: null, DNSNames: null },
        edge: { Aliases: ['api', 'Api-BBB', '0123456789ab'], DNSNames: ['api-bbb', 'api', '0123456789ab', 'backend'] },
        'beta-net': { DNSNames: ['api-bbb'] },
      },
    },
  };
  assert.deepEqual(networkNames(ins, 'api-bbb'), [{ net: 'edge', names: ['api', 'backend'] }]);
  assert.deepEqual(networkNames(null, 'x'), []);
});

test('envHosts: single-label hosts from URLs and *_HOST values, never other text', () => {
  const env = [
    'API_URL=http://api:3000/v1',
    'DATABASE_URL=postgres://app:s3cr3t@postgres:5432/app',
    'REDIS_HOST=redis:6379',
    'CACHE_SERVERS=memcached-1, memcached-2',
    'PUBLIC_URL=https://example.com/app',
    'DB_HOST=db.internal',
    'SECRET_KEY=abc123',
    'NOEQUALS',
  ];
  assert.deepEqual([...envHosts(env)].sort(), ['api', 'memcached-1', 'memcached-2', 'postgres', 'redis']);
  assert.deepEqual([...envHosts(undefined)], []);
});

test('nameClashes: a front end next to another client\'s "api" is at risk', () => {
  const out = nameClashes(fleet());
  assert.equal(out.length, 1);
  const [x] = out;
  assert.equal(x.net, 'edge');
  assert.equal(x.name, 'api');
  assert.deepEqual(x.holders.map((h) => h.project), ['beta']);
  assert.deepEqual(x.atRisk.map((a) => [a.name, a.uses, a.ownUp]), [['web-aaa', false, true]]);
});

test('nameClashes: shared names nobody wants are left alone', () => {
  // both front ends answer to "web" on edge; beta's api sits there too, but its own "web" is on edge
  // beside it, which is two public services side by side rather than a front end reaching across
  assert.ok(!nameClashes(fleet()).some((x) => x.name === 'web'));
});

test('nameClashes: own "api" down means lookups land on the other client', () => {
  const [x] = nameClashes(fleet({ alphaApi: 'x' }));
  assert.equal(x.atRisk[0].ownUp, false);
});

test('nameClashes: an env reference counts even without a same-named service', () => {
  const containers = fleet();
  containers.push(ctr('worker-ggg', 'gamma', 'r', [{ net: 'edge', names: ['worker'] }], ['api']));
  const [x] = nameClashes(containers);
  assert.deepEqual(x.atRisk.map((a) => [a.name, a.uses, a.ownUp]), [['web-aaa', false, true], ['worker-ggg', true, false]]);
});

test('nameClashes: stopped holders and exited askers are ignored', () => {
  const containers = fleet();
  containers[3].state = 'e'; // beta's api stopped: nothing answers "api" on edge
  assert.deepEqual(nameClashes(containers), []);
  const again = fleet();
  again[0].state = 'e';
  assert.deepEqual(nameClashes(again), []);
});

test('nameClashes: the same project on a shared network is not a clash', () => {
  const containers = fleet();
  containers[1].nets.push({ net: 'edge', names: ['api'] }); // alpha's api also on edge
  containers.splice(3, 1); // and beta's api is gone
  assert.deepEqual(nameClashes(containers), []);
});

test('nameClashes: a project-mate the container shares no network with is not its own service', () => {
  const containers = fleet();
  // a separate alpha app on edge with its own network, nowhere near alpha's api
  containers.push(ctr('game-aaa', 'alpha', 'h', [{ net: 'game-net', names: ['game'] }, { net: 'edge', names: ['game'] }]));
  assert.deepEqual(nameClashes(containers)[0].atRisk.map((a) => a.name), ['web-aaa']);
});

test('nameClashes: reaching its own service by a unique alias is safe', () => {
  const containers = fleet();
  containers[1].nets[0].names.push('alpha-api');
  containers[0].refs = ['alpha-api'];
  assert.deepEqual(nameClashes(containers), []);
  containers[0].refs = ['api-aaa']; // or by container name
  assert.deepEqual(nameClashes(containers), []);
});

test('computeFindings: Coolify\'s own containers are named as Coolify', () => {
  const containers = [
    ctr('coolify-db', 'source', 'h', [{ net: 'coolify', names: ['postgres'] }]),
    ctr('api-ccc', 'gamma', 'h', [{ net: 'gamma-net', names: ['api'] }, { net: 'coolify', names: ['api'] }]),
    ctr('postgres-ccc', 'gamma', 'h', [{ net: 'gamma-net', names: ['postgres'] }]),
  ];
  const f = computeFindings({ snap: snap(containers), now: NOW }).findings.find((x) => x.key === 'ctrname:coolify:postgres');
  assert.equal(f.meta, 'Also answered by Coolify');
});

test('computeFindings: name clash is a warning, serious while the own service is down, and acceptable', () => {
  const { findings, checks } = computeFindings({ snap: snap(fleet()), now: NOW });
  const f = findings.find((x) => x.key === 'ctrname:edge:api');
  assert.equal(f.sev, 'warn');
  assert.match(f.title, /"api" is shared across clients on edge/);
  assert.match(f.meta, /beta/);
  assert.match(f.detail, /alpha · web/);
  assert.deepEqual(f.actions, [{ do: 'accept', key: 'ctrname:edge:api', label: 'Expected' }]);
  assert.equal(checks.find((c) => c.label === 'Container names unique across clients').state, 'warn');

  const down = computeFindings({ snap: snap(fleet({ alphaApi: 'x' })), now: NOW }).findings.find((x) => x.key === 'ctrname:edge:api');
  assert.equal(down.sev, 'serious');
  assert.match(down.detail, /can't reach its own "api" right now/);
  assert.deepEqual(down.actions, []);

  const accepted = { accepted: { 'ctrname:edge:api': { t: 1 } } };
  const ok = computeFindings({ snap: snap(fleet()), decisions: accepted, now: NOW });
  assert.ok(!ok.findings.some((x) => x.key.startsWith('ctrname:')));
  assert.equal(ok.checks.find((c) => c.label === 'Container names unique across clients').state, 'pass');
  // accepting doesn't hide it while lookups are actually going to the other client
  const stillDown = computeFindings({ snap: snap(fleet({ alphaApi: 'x' })), decisions: accepted, now: NOW });
  assert.ok(stillDown.findings.some((x) => x.key === 'ctrname:edge:api'));

  assert.equal(alertCategory('ctrname:edge:api'), 'containers');
});
