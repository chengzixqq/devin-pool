import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { randomBytes, randomUUID } from 'node:crypto';
import { sweRouteSettings } from '../src/core.mjs';
import { Adapter } from '../src/adapter.mjs';
import { Store } from '../src/store.mjs';
import { createApp } from '../src/http.mjs';

async function listen(t, server) {
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(() => new Promise(done => { server.close(done); server.closeAllConnections(); }));
  return `http://127.0.0.1:${server.address().port}`;
}

async function fixture(t, mode = 'ok') {
  const seen = [], auth = 'test-upstream-only'; let otherCalls = 0;
  const output = { object: 'response', id: 'resp_fixture', model: 'swe-2', status: 'completed', error: null,
    output: [{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'OK' }] }], usage: { input_tokens: 2, output_tokens: 1, total_tokens: 3 } };
  const origin = await listen(t, createServer(async (req, res) => {
    if (req.headers.authorization !== `Bearer ${auth}`) { res.writeHead(401); return res.end(); }
    if (req.method === 'GET' && req.url === '/v1/models') return res.end(JSON.stringify({ data: [{ id: 'swe-2' }, { id: 'unrelated' }] }));
    if (req.method !== 'POST' || req.url !== '/v1/responses') { res.writeHead(404); return res.end(); }
    const chunks = []; for await (const c of req) chunks.push(c);
    const body = JSON.parse(Buffer.concat(chunks)); seen.push(body);
    if (mode === 'rate') { res.writeHead(429, { 'Retry-After': '120' }); return res.end(); }
    if (body.stream) {
      res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      res.write('event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"OK"}\n\n');
      return res.end(mode === 'truncated' ? '' : `event: response.completed\ndata: ${JSON.stringify({ type: 'response.completed', response: output })}\n\n`);
    }
    res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify(output));
  }));
  const cfg = { masterKey: randomBytes(32), adminToken: 'local-test-admin', upstreamOrigins: [origin], quotaTtlMs: 300000, timeoutMs: 5000, maxBody: 8192, maxResponse: 65536 };
  const store = new Store(':memory:', cfg); t.after(() => store.close());
  const fixed = store.addAccount({ name: 'dedicated', adapter: 'openai', base_url: origin + '/v1', token: auth });
  cfg.sweRoute = sweRouteSettings({ SWE_RESPONSES_GROUP_ID: 'default', SWE_RESPONSES_ACCOUNT_ID: fixed.id });
  const adapter = new Adapter(() => { otherCalls++; throw Error('unexpected legacy transport'); }, cfg);
  const snap = await adapter.probe(store.account(fixed.id), auth, AbortSignal.timeout(3000));
  assert.deepEqual(snap.models, [{ id: 'swe-2' }]); store.saveSnapshot(fixed.id, snap);
  // An eligible-looking second fixture must never receive a fallback request.
  const other = store.addAccount({ name: 'unused', token: 'cog_' + 'fixture'.repeat(4) });
  store.saveSnapshot(other.id, { plan: 'fixture', models: [{ id: 'swe-2' }], windows: [], families: [] });
  const key = store.createKey({ name: 'downstream' });
  const url = await listen(t, createApp(store, adapter, cfg).server);
  const call = (body, path = '/v1/responses') => fetch(url + path, { method: body ? 'POST' : 'GET', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${key.token}` }, body: body && JSON.stringify(body) });
  return { store, cfg, call, fixed, other, seen, otherCalls: () => otherCalls };
}

test('fixed SWE config is optional, but half-configured routes fail closed', () => {
  const id = randomUUID(); assert.equal(sweRouteSettings({}), null);
  for (const env of [{ SWE_RESPONSES_ACCOUNT_ID: id }, { SWE_RESPONSES_GROUP_ID: 'default' }, { SWE_RESPONSES_GROUP_ID: 'default', SWE_RESPONSES_ACCOUNT_ID: 'not-an-id' }])
    assert.throws(() => sweRouteSettings(env), e => e.code === 'invalid_swe_route');
  assert.deepEqual(sweRouteSettings({ SWE_RESPONSES_GROUP_ID: 'default', SWE_RESPONSES_ACCOUNT_ID: id.toUpperCase() }), { groupId: 'default', accountId: id });
});

for (const stream of [false, true]) test(`fixed SWE Responses through gateway: stream=${stream}`, async t => {
  const f = await fixture(t), body = { model: 'swe-2', input: 'OK', stream, max_output_tokens: 32, reasoning: { effort: 'medium' } };
  const r = await f.call(body); assert.equal(r.status, 200);
  if (stream) { const text = await r.text(); assert.match(text, /"delta":"OK"/); assert.match(text, /event: response\.completed/); }
  else { const data = await r.json(); assert.equal(data.status, 'completed'); assert.equal(data.output[0].content[0].text, 'OK'); }
  const log = f.store.get('select account_id,status,usage from requests where id=?', r.headers.get('x-request-id'));
  assert.equal(log.account_id, f.fixed.id); assert.equal(log.status, 'succeeded'); assert.equal(JSON.parse(log.usage).total_tokens, 3);
  assert.deepEqual(f.seen, [body]); assert.equal(f.otherCalls(), 0);
});

test('fixed SWE honors Retry-After and does not retry or switch accounts', async t => {
  const f = await fixture(t, 'rate'), body = { model: 'swe-2', input: 'OK' };
  const r = await f.call(body); assert.equal(r.status, 429); assert.equal(r.headers.get('retry-after'), '120'); await r.text();
  const next = await f.call(body); assert.equal(next.status, 503); assert.equal((await next.json()).error.code, 'fixed_swe_unavailable');
  assert.equal(f.seen.length, 1); assert.equal(f.otherCalls(), 0);
});

test('wrong group binding or protocol cannot send fixed SWE to another account', async t => {
  const f = await fixture(t);
  const wrong = await f.call({ model: 'swe-2', messages: [{ role: 'user', content: 'OK' }] }, '/v1/chat/completions');
  assert.equal(wrong.status, 400); assert.equal((await wrong.json()).error.code, 'unsupported_protocol');
  const g = f.store.createGroup({ id: 'another', name: 'Another' });
  const external = f.store.addAccount({ group_id: g.id, name: 'other group', adapter: 'openai', base_url: f.cfg.upstreamOrigins[0] + '/v1', token: 'another-fixture' });
  f.store.saveSnapshot(external.id, { models: [{ id: 'swe-2' }] }); f.cfg.sweRoute.accountId = external.id;
  assert.equal((await f.call({ model: 'swe-2', input: 'OK' })).status, 503);
  assert.deepEqual((await (await f.call(null, '/v1/models')).json()).data, []);
  assert.deepEqual(f.store.models({ group_id: g.id }).map(m => m.id), ['swe-2']);
  assert.equal(f.otherCalls(), 0); assert.equal(f.seen.length, 0);
});

test('SWE stream without a completion marker is not billed as a local success', async t => {
  const f = await fixture(t, 'truncated'); const r = await f.call({ model: 'swe-2', input: 'OK', stream: true });
  assert.match(await r.text(), /incomplete_stream/);
  assert.equal(f.store.get('select status from requests where id=?', r.headers.get('x-request-id')).status, 'failed');
  assert.equal(f.otherCalls(), 0); assert.equal(f.seen.length, 1);
});
