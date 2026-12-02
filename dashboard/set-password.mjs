#!/usr/bin/env node
// Set the dashboard username and password. Run it as the dashboard user on the server:
//   sudo -u nwdash /opt/sitewatch-node/bin/node /opt/sitewatch/dashboard/set-password.mjs --user chase
// Options:
//   --user NAME          sign-in name (kept from before if left out)
//   --remove-passkeys    also delete every registered passkey (use if a device was lost)
//   --stdin              read the password from standard input instead of prompting (for scripts)
// Every signed-in session is signed out.
import { randomBytes } from 'node:crypto';
import { loadDotEnv, dashPaths } from './lib/config.mjs';
import { readJson, writeJson } from '../src/state.mjs';
import { hashPassword, MIN_PASSWORD } from './server/auth.mjs';

function arg(name) {
  const i = process.argv.indexOf(name);
  return i > 0 ? process.argv[i + 1] : undefined;
}
const has = (name) => process.argv.includes(name);

function prompt(question) {
  return new Promise((resolve, reject) => {
    const { stdin, stdout } = process;
    if (!stdin.isTTY) return reject(new Error('No terminal to type into. Use --stdin to pipe the password in.'));
    stdout.write(question);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    let value = '';
    const done = (err) => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.removeListener('data', onData);
      stdout.write('\n');
      err ? reject(err) : resolve(value);
    };
    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n') return done();
        if (ch === '\u0003') return done(new Error('Cancelled.'));
        if (ch === '\u007f' || ch === '\b') value = value.slice(0, -1);
        else if (ch >= ' ') value += ch;
      }
    };
    stdin.on('data', onData);
  });
}

async function readStdin() {
  let text = '';
  for await (const c of process.stdin) text += c;
  return text.replace(/\r?\n$/, '');
}

async function main() {
  if (process.env.DASH_DOTENV) loadDotEnv(process.env.DASH_DOTENV);
  else loadDotEnv('/etc/nightwatch-dash/env');
  process.umask(0o077);
  const P = dashPaths();
  const auth = await readJson(P.auth, { user: null, hash: null, passkeys: [] });
  const user = (arg('--user') ?? auth.user ?? '').trim();
  if (!/^[\w.@-]{1,64}$/.test(user)) throw new Error('Give a username with --user (letters, numbers, . _ - @).');

  let password;
  if (has('--stdin')) password = await readStdin();
  else {
    password = await prompt(`New password for ${user} (at least ${MIN_PASSWORD} characters): `);
    const again = await prompt('Type it again: ');
    if (again !== password) throw new Error('The two passwords did not match. Nothing was changed.');
  }
  const hash = await hashPassword(password);
  const next = { ...auth, user, hash, passwordAt: Date.now(), userId: auth.userId ?? randomBytes(16).toString('base64url'), passkeys: has('--remove-passkeys') ? [] : auth.passkeys ?? [] };
  await writeJson(P.auth, next);
  await writeJson(P.sessions, {});
  console.log(`Saved. Sign in as ${user}.${has('--remove-passkeys') ? ' All passkeys were removed.' : ''} Every session was signed out.`);
  console.log('Restart the web service so it drops sessions it has in memory: systemctl restart nightwatch-web');
}

main().catch((e) => {
  console.error(e.message);
  process.exit(1);
});
