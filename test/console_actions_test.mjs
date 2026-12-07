import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const source = readFileSync(new URL('../priv/static/console.html', import.meta.url), 'utf8');

function handlers(pattern, api) {
  const elements = new Map();
  const notices = [];
  const $ = id => {
    if (!elements.has(id)) elements.set(id, { value: '' });
    return elements.get(id);
  };
  const context = vm.createContext({
    $, api, selectedProject: 1, window: {}, esc: String,
    say: (...notice) => notices.push(notice),
    rows: (element, data, render) => { element.innerHTML = data.map(render).join(''); },
  });
  vm.runInContext(source.split('\n').filter(line => pattern.test(line)).join('\n'), context);
  return { $, context, notices };
}

test('launch refreshes the list, hides non-draft actions, and shows API errors', async () => {
  let status = 'draft';
  const api = async (path, options) => {
    if (!options) return [
      { id: 1, name: 'Plan', status },
      { id: 2, name: 'Another draft', status: 'draft' },
      { id: 3, name: 'Finished', status: 'completed' },
    ];
    if (path !== '/api/campaigns/1/launch') throw new Error('campaign is already running');
    status = 'running';
    return { queued: 1 };
  };
  const { $, context, notices } = handlers(/^(async function refreshCampaigns|window\.launchCampaign)/, api);
  await vm.runInContext('refreshCampaigns()', context);
  assert.match($('campaignsBody').innerHTML, /launchCampaign\(1\)/);
  await context.window.launchCampaign(1);
  assert.match($('campaignsBody').innerHTML, /running/);
  assert.doesNotMatch($('campaignsBody').innerHTML, /launchCampaign\([13]\)/);
  assert.match($('campaignsBody').innerHTML, /launchCampaign\(2\)/);
  assert.deepEqual(notices.at(-1), ['queued 1 campaign tasks']);
  await context.window.launchCampaign(2);
  assert.deepEqual(notices.at(-1), ['campaign is already running', true]);
});

test('the egress form reports the backend rejection for an incomplete proxy', async () => {
  const message = 'egress profile invalid or name already used';
  const { $, notices } = handlers(/^\$\('addEgress'\)/, async (path, options) => {
    assert.equal(path, '/api/egress');
    assert.equal(JSON.parse(options.body).port, null);
    throw new Error(message);
  });
  $('egressKind').value = 'http';
  await $('addEgress').onclick();
  assert.deepEqual(notices, [[message, true]]);
});
