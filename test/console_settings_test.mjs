import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function modelForm() {
  const consoleHtml = readFileSync(new URL('../priv/static/console.html', import.meta.url), 'utf8');
  const section = /let savedLlmSettings=[\s\S]+?(?=\n\$\('newChat'\))/.exec(consoleHtml)[0];
  const elements = new Map();
  const $ = id => {
    if (!elements.has(id)) elements.set(id, { value: '' });
    return elements.get(id);
  };
  const custom = 'https://provider.example.invalid/v1/chat/completions';
  let saved = [
    { provider: 'openai', endpoint: custom, model: 'before', api_key_set: true },
    { provider: 'anthropic', endpoint: '', model: 'other', api_key_set: true },
  ];
  let submitted;
  let reads = 0;
  const notices = [];
  const api = async (_path, options) => {
    if (!options) {
      reads++;
      return saved;
    }
    submitted = JSON.parse(options.body);
    const { api_key, ...publicSettings } = submitted;
    saved = [{ ...saved[0], ...publicSettings }, saved[1]];
  };
  $('llmProvider').value = 'openai';
  const context = vm.createContext({ $, api, esc: String, say: (...args) => notices.push(args) });
  vm.runInContext(section, context);
  return {
    $, custom, notices,
    edit(id, value) {
      $(id).value = value;
      $(id).oninput();
    },
    refresh: () => vm.runInContext('refreshAgent()', context),
    replace: updates => { saved = [{ ...saved[0], ...updates }, saved[1]]; },
    get saved() { return saved[0]; },
    get submitted() { return submitted; },
    get reads() { return reads; },
  };
}

test('model-only edits refresh the endpoint but never submit an endpoint override', async () => {
  const form = modelForm();
  const { $, custom, edit, refresh, replace } = form;
  assert.equal($('saveLlm').disabled, true);
  await refresh();
  assert.equal($('llmEndpoint').value, custom);
  edit('llmModel', 'after');
  const replacement = 'https://replacement.example.invalid/v1/chat/completions';
  replace({ endpoint: replacement, model: 'from another tab' });
  await refresh();
  assert.equal($('llmEndpoint').value, replacement);
  assert.equal($('llmModel').value, 'after');
  const newest = 'https://newest.example.invalid/v1/chat/completions';
  replace({ endpoint: newest });
  await $('saveLlm').onclick();
  assert.deepEqual(form.submitted, { provider: 'openai', model: 'after', api_key: '' });
  assert.equal(form.saved.endpoint, newest);
  assert.equal($('llmEndpoint').value, newest);
  assert.equal(form.reads, 3);
  assert.deepEqual(form.notices, []);
});

test('refreshing preserves endpoint, model, and key drafts', async () => {
  const { $, edit, refresh, replace, notices } = modelForm();
  await refresh();
  edit('llmEndpoint', 'https://draft.example.invalid/v1/chat/completions');
  edit('llmModel', 'unsaved');
  edit('llmKey', 'test-only-key');
  replace({ endpoint: 'https://replacement.example.invalid/v1/chat/completions', model: 'other tab' });
  await refresh();
  assert.equal($('llmEndpoint').value, 'https://draft.example.invalid/v1/chat/completions');
  assert.equal($('llmModel').value, 'unsaved');
  assert.equal($('llmKey').value, 'test-only-key');
  $('llmProvider').value = 'anthropic';
  $('llmProvider').onchange();
  assert.equal($('llmEndpoint').value, '');
  assert.equal($('llmModel').value, 'other');
  assert.equal($('llmKey').value, '');
  assert.deepEqual(notices, []);
});

test('a key draft is not automatically sent to a refreshed endpoint', async () => {
  const form = modelForm();
  const { $, edit, refresh, replace, notices } = form;
  await refresh();
  edit('llmKey', 'test-only-key');
  const endpoint = 'https://replacement.example.invalid/v1/chat/completions';
  replace({ endpoint, model: 'updated model' });
  await refresh();
  assert.equal($('llmKey').value, 'test-only-key');
  assert.equal($('llmEndpoint').value, endpoint);
  assert.equal($('llmModel').value, 'updated model');
  await $('saveLlm').onclick();
  assert.equal(form.submitted, undefined);
  assert.match(notices.at(-1)[0], /Re-enter the API key/);
  edit('llmKey', 'replacement-test-key');
  await $('saveLlm').onclick();
  assert.deepEqual(form.submitted, {
    provider: 'openai', endpoint, model: 'updated model', api_key: 'replacement-test-key',
  });
  assert.equal($('llmKey').value, '');
});
