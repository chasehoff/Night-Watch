// Pure: which findings deserve a push this run. One push when a finding opens; quiet while it stays
// open; it can push again if it closes and reopens after the cooldown.
import { alertCategory, inQuietHours, DEFAULT_SETTINGS } from './findings.mjs';

export const EMPTY_ALERT_STATE = { open: {}, sent: {} };
const COOLDOWN = 6 * 3600_000;
const PRIORITY = { crit: 5, serious: 4, warn: 3 };
const TAGS = { crit: ['rotating_light'], serious: ['warning'], warn: ['eyes'] };

/**
 * @returns { send: [{ key, finding }], state }
 */
export function planAlerts(findings, state = EMPTY_ALERT_STATE, settings = DEFAULT_SETTINGS, now = Date.now()) {
  const s = { open: { ...(state.open ?? {}) }, sent: { ...(state.sent ?? {}) } };
  const push = { ...DEFAULT_SETTINGS.push, ...(settings?.push ?? {}) };
  const cats = { ...DEFAULT_SETTINGS.categories, ...(settings?.categories ?? {}) };
  const quiet = inQuietHours(settings?.quiet, now);
  const current = new Set();
  const send = [];

  for (const f of findings) {
    if (f.noAlert || !(f.sev in PRIORITY)) continue;
    for (const key of f.alertKeys ?? [f.key]) {
      current.add(key);
      if (s.open[key]) continue;
      if (!push[f.sev] || cats[alertCategory(key)] === false) {
        s.open[key] = now; // muted: remember it so unmuting later doesn't replay it
        continue;
      }
      if (quiet && f.sev !== 'crit') continue; // held: pushes after quiet hours if still open
      s.open[key] = now;
      if (s.sent[key] && now - s.sent[key] < COOLDOWN) continue;
      s.sent[key] = now;
      if (!send.some((x) => x.finding === f)) send.push({ key, finding: f });
    }
  }
  for (const k of Object.keys(s.open)) if (!current.has(k)) delete s.open[k];
  for (const [k, t] of Object.entries(s.sent)) if (now - t > 30 * 86_400_000) delete s.sent[k];
  return { send, state: s };
}

/** ntfy messages for this run: one each, or one summary when there are many. */
export function alertMessages(send, { click = null, max = 3 } = {}) {
  const msg = (f) => ({
    title: `Night Watch: ${f.title}`,
    message: [f.detail, f.meta && !f.detail?.includes(f.meta) ? f.meta : null].filter(Boolean).join('\n'),
    priority: PRIORITY[f.sev],
    tags: TAGS[f.sev],
    ...(click ? { click } : {}),
  });
  if (send.length <= max) return send.map(({ finding }) => msg(finding));
  const worst = Math.max(...send.map(({ finding }) => PRIORITY[finding.sev]));
  return [
    {
      title: `Night Watch: ${send.length} new issues`,
      message: send.map(({ finding: f }) => `• ${f.title}`).join('\n'),
      priority: worst,
      tags: ['rotating_light'],
      ...(click ? { click } : {}),
    },
  ];
}
