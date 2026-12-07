import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

test('editing a saved model submits its existing endpoint without the key', async () => {
  const consoleHtml = readFileSync(new URL('../priv/static/console.html', import.meta.url), 'utf8');
  const section = /let savedLlmSettings=\[\];[\s\S]+?(?=\n\$\('newChat'\))/.exec(consoleHtml)[0];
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
  const api = async (_path, options) => {
    if (!options) return saved;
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
  $('llmProvider').value = 'anthropic';
  $('llmProvider').onchange();
  assert.equal($('llmEndpoint').value, '');
  assert.equal($('llmModel').value, 'other');
});
