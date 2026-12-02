// The dashboard has no build step, so the browser runs web/ as written. Keep it working on older iPads
// (Safari 13.1, iPadOS 13): one piece of newer syntax stops the whole app from starting.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const WEB = new URL('../dashboard/web/', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
const js = readdirSync(join(WEB, 'js'))
  .filter((f) => f.endsWith('.js'))
  .map((f) => ({ f: `js/${f}`, s: readFileSync(join(WEB, 'js', f), 'utf8') }));
const css = readFileSync(join(WEB, 'app.css'), 'utf8');
const strip = (s) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');

const SYNTAX = [
  [/\?\?=|\|\|=|&&=/, 'logical assignment (Safari 14)'],
  [/\(\?<[=!]/, 'regex lookbehind (Safari 16.4)'],
  [/(^|[^\w$."'`])\d+_\d/, 'numeric separators'],
  [/^(?:await |(?:const|let) [^=]+= await )/m, 'top-level await (Safari 15)'],
  [/^\s+(?:static\s+)?#?[A-Za-z_$][\w$]*\s*(?:=[^=>]|;)/m, 'a class field', (s) => [...s.matchAll(/class [\s\S]*?\n\}/g)].map((m) => m[0].replace(/^\s*(?:constructor|[\w$]+)\s*\([\s\S]*?\n  \}/gm, '')).join('\n')],
];
const APIS = [
  [/structuredClone|Object\.hasOwn|\.findLast|\.toSorted|\.toReversed|\.toSpliced|Object\.groupBy|randomUUID|AbortSignal\.timeout/, 'a Safari 15.4+ built-in'],
  [/replaceChildren|requestIdleCallback/, 'a built-in older Safari lacks'],
  [/['"`][^'"`]*:(?:focus-visible|has\()[^'"`]*['"`]/, ':focus-visible or :has() in a selector string (throws before Safari 15.4)'],
];

test('browser JavaScript avoids syntax older Safari cannot parse', () => {
  for (const { f, s } of js) {
    for (const [re, what, pick] of SYNTAX) {
      const body = pick ? pick(strip(s)) : strip(s);
      assert.doesNotMatch(body, re, `${f} uses ${what}`);
    }
  }
});

test('browser JavaScript avoids built-ins older Safari lacks (.at() is filled in by compat.js)', () => {
  for (const { f, s } of js) {
    for (const [re, what] of APIS) {
      const lines = strip(s).split('\n').filter((l) => re.test(l) && !/focusRing|try \{/.test(l) && !/return el\.matches\(':focus-visible'\)/.test(l));
      assert.deepEqual(lines, [], `${f} uses ${what}`);
    }
  }
});

test('CSS avoids properties older Safari ignores in ways that break the layout', () => {
  const c = strip(css);
  assert.doesNotMatch(c, /(^|[;{\s])inset:/, 'inset (Safari 14.1): use top/right/bottom/left');
  const plain = (c.match(/(^|[;{])backdrop-filter:/g) ?? []).length;
  const webkit = (c.match(/-webkit-backdrop-filter:/g) ?? []).length;
  assert.equal(webkit, plain, 'every backdrop-filter needs -webkit-backdrop-filter next to it (Safari before 18)');
  assert.doesNotMatch(c, /:has\(|color-mix\(|@container/, 'Safari 15.4+/16+ CSS');
});

test('compat.js loads before the app and stays plain ES5', () => {
  const html = readFileSync(join(WEB, 'index.html'), 'utf8');
  const compat = html.indexOf('src="compat.js"');
  assert.ok(compat > 0 && compat < html.indexOf('src="js/app.js"'), 'compat.js comes first');
  assert.doesNotMatch(html.slice(compat - 40, compat), /type="module"/, 'compat.js is a plain script');
  const src = strip(readFileSync(join(WEB, 'compat.js'), 'utf8'));
  assert.doesNotMatch(src, /=>|`|\b(?:let|const|class)\b|\?\.|\?\?/, 'compat.js must run in browsers too old for the app');
  assert.match(readFileSync(join(WEB, 'js', 'app.js'), 'utf8'), /window\.NW_STARTED = true/);
});
