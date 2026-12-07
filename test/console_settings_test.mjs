import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

test('editing a saved model submits its existing endpoint without the key', async () => {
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
  const api = async (_path, options) => {
    if (!options) {
      reads++;
      return saved;
    }
    submitted = JSON.parse(options.body);
    saved = [{ ...saved[0], ...submitted }, saved[1]];
  };
  $('llmProvider').value = 'openai';
  const context = vm.createContext({ $, api, esc: String, say: assert.fail });
  vm.runInContext(section, context);
  assert.equal($('saveLlm').disabled, true);
  await vm.runInContext('refreshAgent()', context);
  $('llmModel').value = 'after';
  await $('saveLlm').onclick();
  assert.deepEqual(submitted, { provider: 'openai', endpoint: custom, model: 'after', api_key: '' });
  assert.equal(reads, 2);
  $('llmEndpoint').value = 'https://draft.example.invalid/v1/chat/completions';
  $('llmModel').value = 'unsaved';
  $('llmKey').value = 'test-only-key';
  await vm.runInContext('refreshAgent()', context);
  assert.equal(reads, 2);
  assert.equal($('llmEndpoint').value, 'https://draft.example.invalid/v1/chat/completions');
  assert.equal($('llmModel').value, 'unsaved');
  assert.equal($('llmKey').value, 'test-only-key');
  $('llmProvider').value = 'anthropic';
  $('llmProvider').onchange();
  assert.equal($('llmEndpoint').value, '');
  assert.equal($('llmModel').value, 'other');
});
