import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const source = readFileSync(new URL('../priv/static/console.html', import.meta.url), 'utf8');
const campaignSource = source.slice(source.indexOf("$('createCampaign').onclick"), source.indexOf('let savedLlmSettings='));

function handlers(pattern, api) {
  const elements = new Map();
  const notices = [];
  const listeners = new Map();
  const timers = new Map();
  let timerId = 0;
  const document = {
    visibilityState: 'visible',
    addEventListener: (event, listener) => listeners.set(event, listener),
  };
  const $ = id => {
    if (!elements.has(id)) elements.set(id, { value: '' });
    return elements.get(id);
  };
  const context = vm.createContext({
    $, api, document, token: 'test-session', selectedProject: 1, window: {}, esc: String,
    setTimeout: (callback, delay) => {
      timers.set(++timerId, { callback, delay });
      return timerId;
    },
    clearTimeout: id => timers.delete(id),
    say: (...notice) => notices.push(notice),
    rows: (element, data, render) => { element.innerHTML = data.map(render).join(''); },
  });
  const script = typeof pattern === 'string' ? pattern : source.split('\n').filter(line => pattern.test(line)).join('\n');
  vm.runInContext(script, context);
  $('pane-intel').classList = new Set(['active']);
  $('pane-intel').classList.contains = $('pane-intel').classList.has;
  return { $, context, document, listeners, notices, timers };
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
  const { $, context, notices } = handlers(campaignSource, api);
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

test('clearing the campaign project removes old launch actions and ignores a late response', async () => {
  let reply;
  const draft = [{ id: 1, name: 'Plan', status: 'draft' }];
  const { $, context } = handlers(campaignSource, () => reply);
  context.selectedProject = null;
  $('campaignProject').value = '1';
  reply = Promise.resolve(draft);
  await $('campaignProject').onchange();
  assert.match($('campaignsBody').innerHTML, /launchCampaign\(1\)/);

  let finish;
  reply = new Promise(resolve => { finish = resolve; });
  const pending = $('campaignProject').onchange();
  $('campaignProject').value = '';
  await $('campaignProject').onchange();
  assert.doesNotMatch($('campaignsBody').innerHTML, /launchCampaign/);
  finish(draft);
  await pending;
  assert.doesNotMatch($('campaignsBody').innerHTML, /launchCampaign/);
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

test('campaign polling reads only while running in the visible Intel tab', async () => {
  let status = 'running';
  let reads = 0;
  const { $, context, document, listeners, timers } = handlers(campaignSource, async (path, options) => {
    assert.equal(path, '/api/campaigns?project=1');
    assert.equal(options, undefined);
    reads++;
    return [{ id: 1, name: 'Plan', status }];
  });
  const runTimer = async () => {
    assert.equal(timers.size, 1);
    const [[id, { callback, delay }]] = timers;
    assert.equal(delay, 4000);
    timers.delete(id);
    await callback();
  };
  await vm.runInContext('refreshCampaigns()', context);
  assert.equal(reads, 1);
  await runTimer();
  assert.equal(reads, 2);
  assert.equal(timers.size, 1);

  document.visibilityState = 'hidden';
  listeners.get('visibilitychange')();
  assert.equal(timers.size, 0);
  document.visibilityState = 'visible';
  listeners.get('visibilitychange')();
  assert.equal(timers.size, 1);
  $('pane-intel').classList.delete('active');
  vm.runInContext('scheduleCampaignPoll()', context);
  assert.equal(timers.size, 0);
  $('pane-intel').classList.add('active');
  vm.runInContext('scheduleCampaignPoll()', context);

  status = 'completed';
  await runTimer();
  assert.equal(reads, 3);
  assert.match($('campaignsBody').innerHTML, /completed/);
  assert.equal(timers.size, 0);
});
