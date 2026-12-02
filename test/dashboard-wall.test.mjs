// The wall view's own logic: night hours, the 6 AM rollover, which findings turn it red, and this device's settings.
// The module runs in the browser, so give it the few globals it touches when it loads.
import { test } from 'node:test';
import assert from 'node:assert/strict';

const store = new Map();
globalThis.window = { NW_ICONS: {} };
globalThis.document = { addEventListener() {}, getElementById: () => null, querySelector: () => null };
globalThis.localStorage = { getItem: (k) => (store.has(k) ? store.get(k) : null), setItem: (k, v) => store.set(k, String(v)) };
const { isNight, nextHour, wallStatus, shouldDim, device, NIGHT } = await import('../dashboard/web/js/wall.js');

const at = (h, m = 0) => new Date(2026, 11, 2, h, m, 0, 0);

test('night runs from 11 PM to 6 AM by the device clock', () => {
  assert.deepEqual(NIGHT, { from: 23, to: 6 });
  for (const h of [23, 0, 3, 5]) assert.equal(isNight(at(h, 30)), true, `${h}:30 is night`);
  for (const h of [6, 7, 12, 18, 22]) assert.equal(isNight(at(h, 30)), false, `${h}:30 is day`);
  assert.equal(isNight(at(22, 59)), false);
  assert.equal(isNight(at(5, 59)), true);
});

test('a night window that does not cross midnight works too', () => {
  assert.equal(isNight(at(1), 1, 5), true);
  assert.equal(isNight(at(5), 1, 5), false);
  assert.equal(isNight(at(23), 1, 5), false);
});

test('nextHour gives the next 6:00, today or tomorrow', () => {
  assert.equal(nextHour(at(2, 15).getTime(), 6), at(6).getTime());
  assert.equal(nextHour(at(23, 40).getTime(), 6), new Date(2026, 11, 3, 6).getTime());
  assert.equal(nextHour(at(6).getTime(), 6), new Date(2026, 11, 3, 6).getTime(), 'exactly 6:00 rolls to tomorrow');
});

test('only critical and serious findings make it urgent; confirm items never count', () => {
  assert.deepEqual(wallStatus([]), { tone: 'good', text: 'All clear', urgent: [], open: [] });
  assert.equal(wallStatus(undefined).tone, 'good');
  const confirm = { key: 'a', sev: 'confirm' };
  assert.equal(wallStatus([confirm]).text, 'All clear');
  const warn = { key: 'b', sev: 'warn' };
  assert.deepEqual([wallStatus([warn, confirm]).tone, wallStatus([warn, confirm]).text], ['warn', '1 to look at']);
  assert.equal(wallStatus([warn, confirm]).urgent.length, 0);
  const serious = { key: 'c', sev: 'serious' };
  const s = wallStatus([warn, serious]);
  assert.deepEqual([s.tone, s.text, s.urgent.length, s.open.length], ['serious', '1 thing needs you', 1, 2]);
  const crit = { key: 'd', sev: 'crit' };
  const c = wallStatus([serious, crit, warn]);
  assert.deepEqual([c.tone, c.text], ['crit', '2 things need you']);
});

test('dimming: night hours, the tap-menu override, and alerts that wake it', () => {
  const night = at(1);
  const day = at(14);
  const crit = { key: 'site:down', sev: 'crit' };
  const later = { key: 'fw:off', sev: 'crit' };
  assert.equal(shouldDim({ date: night }), true, 'dim at night');
  assert.equal(shouldDim({ date: day }), false, 'bright by day');
  assert.equal(shouldDim({ date: night, nightOn: false }), false, 'night dimming turned off on this device');
  assert.equal(shouldDim({ date: night, urgent: [crit] }), false, 'an alert wakes it');
  assert.equal(shouldDim({ date: day, override: { dim: true } }), true, '"Dim now" by day');
  assert.equal(shouldDim({ date: night, override: { dim: false } }), false, '"Brighten" at night');
  // "Dim now" while an alert shows acknowledges it; only a new one wakes the screen again
  assert.equal(shouldDim({ date: night, urgent: [crit], ack: ['site:down'], override: { dim: true } }), true);
  assert.equal(shouldDim({ date: night, urgent: [crit, later], ack: ['site:down'], override: { dim: true } }), false);
});

test('device settings live in this browser: wall view off and night dimming on until changed', () => {
  store.clear();
  assert.equal(device.get('start'), false);
  assert.equal(device.get('night'), true);
  device.set('start', true);
  device.set('night', false);
  assert.equal(store.get('nw.wall.start'), '1');
  assert.equal(device.get('start'), true);
  assert.equal(device.get('night'), false);
});

test('device settings fall back to the defaults when storage throws (Safari private mode)', () => {
  const real = globalThis.localStorage;
  globalThis.localStorage = {
    getItem() {
      throw new Error('denied');
    },
    setItem() {
      throw new Error('denied');
    },
  };
  try {
    assert.equal(device.get('start'), false);
    assert.equal(device.get('night'), true);
    assert.doesNotThrow(() => device.set('start', true));
  } finally {
    globalThis.localStorage = real;
  }
});
