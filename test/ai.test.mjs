import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import Anthropic from '@anthropic-ai/sdk';
import { triageIncident, writeDigest, setClient } from '../src/ai.mjs';

let calls;
let quietError;
let quietLog;

function fakeClient(respond) {
  return { beta: { messages: { create: async (params, opts) => { calls.push({ params, opts }); return respond(params); } } } };
}
const reply = (content, extra = {}) => ({ stop_reason: 'end_turn', content, usage: { input_tokens: 10, output_tokens: 5 }, model: 'claude-opus-5-5', ...extra });

beforeEach(() => {
  calls = [];
  quietError = console.error;
  quietLog = console.log;
  console.error = () => {};
  console.log = () => {};
});

test.afterEach(() => {
  console.error = quietError;
  console.log = quietLog;
});

test('request uses Opus 5.5, low effort, default fallbacks, and no tools', async () => {
  setClient(fakeClient(() => reply([{ type: 'text', text: 'Proxy is up but the app behind it is not.' }])));
  const out = await triageIncident({ site: { name: 'a.example' } });
  assert.equal(out, 'Proxy is up but the app behind it is not.');
  const { params, opts } = calls[0];
  assert.equal(params.model, 'claude-opus-5-5');
  assert.deepEqual(params.output_config, { effort: 'low' });
  assert.equal(params.fallbacks, 'default');
  assert.deepEqual(params.betas, ['server-side-fallback-2026-07-01']);
  assert.equal(params.tools, undefined);
  assert.equal(params.thinking, undefined);
  assert.match(params.messages[0].content, /<diagnostics>/);
  assert.equal(opts.timeout, 60_000);
  assert.equal(opts.maxRetries, 1);
});

test('only text blocks are kept, joined and trimmed', async () => {
  setClient(fakeClient(() => reply([{ type: 'thinking', thinking: '' }, { type: 'text', text: ' line one\n' }, { type: 'text', text: 'line two ' }])));
  assert.equal(await writeDigest({ actionItems: [] }), 'line one\nline two');
});

test('a refusal returns null so the caller falls back', async () => {
  setClient(fakeClient(() => reply([], { stop_reason: 'refusal', stop_details: { category: null } })));
  assert.equal(await writeDigest({}), null);
});

test('empty text returns null', async () => {
  setClient(fakeClient(() => reply([])));
  assert.equal(await triageIncident({}), null);
});

test('API errors return null instead of throwing', async () => {
  for (const err of [
    new Anthropic.AuthenticationError(401, { type: 'error', error: { type: 'authentication_error', message: 'bad key' } }, 'bad key', new Headers()),
    new Anthropic.RateLimitError(429, { type: 'error', error: { type: 'rate_limit_error', message: 'slow down' } }, 'slow down', new Headers()),
    new Error('socket hang up'),
  ]) {
    setClient(fakeClient(() => {
      throw err;
    }));
    assert.equal(await triageIncident({}), null);
  }
});
