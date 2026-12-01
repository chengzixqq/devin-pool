import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { Adapter, STATUS_RPC, MODELS_RPC } from '../src/adapter.mjs';
import * as wire from '../vendor/magpie-devin/index.mjs';

function endFrame(error) { const data = Buffer.from(JSON.stringify(error ? { error } : {})), head = Buffer.alloc(5); head[0] = 2; head.writeUInt32BE(data.length, 1); return Buffer.concat([head, data]); }
const families = [{ uid: 'fixture', label: 'Fixture', aliases: [], models: [{ id: 'fixture-high', name: 'Fixture High' }] }];
async function upstream(t, mode = 'ok') {
  const paths = [], requests = [];
  const server = createServer(async (req, res) => {
    paths.push(req.url); const chunks = []; for await (const c of req) chunks.push(c); requests.push(Buffer.concat(chunks));
    if (req.url === STATUS_RPC) {
      assert.equal(JSON.parse(requests.at(-1)).metadata.apiKey, 'cog_test');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ userStatus: { planStatus: { planInfo: { planName: 'Test Plan', billingStrategy: 'BILLING_STRATEGY_QUOTA' }, weeklyQuotaRemainingPercent: 79, weeklyQuotaResetAtUnix: '2000000000' } } }));
    }
    if (req.url === MODELS_RPC) return res.end(new wire.PB().bytes(1, new wire.PB().str(1, 'Fixture High').str(22, 'fixture-high').bytes(23, new wire.PB().str(23, 'fixture'))).done());
    assert.match(req.url, /GetChatMessage$/);
    if (mode === 'rate') { res.writeHead(429, { 'Retry-After': '321' }); return res.end('{"code":"resource_exhausted"}'); }
    res.writeHead(200, { 'Content-Type': 'application/connect+proto' });
    if (mode === 'denied') return res.end(endFrame({ code: 'permission_denied', message: 'seat missing' }));
    if (mode === 'tool') {
      res.write(wire.frame(new wire.PB().bytes(6, new wire.PB().str(1, 'Lookup:0#abc').str(2, 'lookup').str(3, '{"q":"test"}')).done()));
      res.write(wire.frame(new wire.PB().varint(5, 10).bytes(7, new wire.PB().varint(2, 10).varint(3, 4)).done()));
    } else {
      res.write(wire.frame(new wire.PB().str(3, '你好，fixture').done()));
      if (mode === 'truncated') return res.end();
      res.write(wire.frame(new wire.PB().varint(5, 1).bytes(7, new wire.PB().varint(2, 10).varint(3, 4)).done()));
    }
    res.end(endFrame());
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(() => new Promise(resolve => { server.closeAllConnections(); server.close(resolve); }));
  const account = { adapter: 'devin', base_url: `http://127.0.0.1:${server.address().port}`, snapshot: { families } };
  return { account, paths, requests };
}
test('real probe codec reads status and model protobuf from HTTP fixture', async t => {
  const s = await upstream(t), out = await new Adapter().probe(s.account, 'cog_test', AbortSignal.timeout(2000));
  assert.equal(out.plan, 'Test Plan'); assert.equal(out.windows[0].remaining, 79);
  assert.ok(out.models.some(m => m.id === 'fixture-high')); assert.ok(!out.models.some(m => m.id === 'swe-2'));
  assert.deepEqual(s.paths, [STATUS_RPC, MODELS_RPC]);
});
for (const protocol of ['chat/completions', 'responses', 'messages']) for (const stream of [false, true])
  test(`real Connect codec → ${protocol}, stream=${stream}`, async t => {
    const s = await upstream(t), body = { model: protocol === 'messages' ? 'claude-fixture' : 'fixture', stream, max_tokens: 64, ...(protocol === 'responses' ? { input: 'hi' } : { messages: [{ role: 'user', content: 'hi' }] }) };
    const r = await new Adapter().complete(s.account, 'cog_test', protocol, body, AbortSignal.timeout(2000));
    assert.equal(r.status, 200); const data = await r.text(); assert.ok(data.includes('你好，fixture'));
    assert.ok(data.includes(stream ? (protocol === 'chat/completions' ? '[DONE]' : protocol === 'responses' ? 'response.completed' : 'message_stop') : protocol === 'chat/completions' ? 'chat.completion' : protocol === 'responses' ? 'output' : 'message'));
    assert.equal(s.paths.length, 1);
  });
test('native tool call passes through Connect → OpenAI with reversible ID', async t => {
  const s = await upstream(t, 'tool');
  const r = await new Adapter().complete(s.account, 'cog_test', 'chat/completions', { model: 'fixture', messages: [{ role: 'user', content: 'lookup' }] }, AbortSignal.timeout(2000));
  const data = await r.json(), msg = data.choices[0]; assert.equal(msg.finish_reason, 'tool_calls');
  assert.equal(msg.message.tool_calls[0].function.name, 'lookup'); assert.equal(wire.inID(msg.message.tool_calls[0].id), 'Lookup:0#abc');
  assert.equal(data.usage.total_tokens, 14);
});
test('adapter retains HTTP Retry-After for all three protocols', async t => {
  const s = await upstream(t, 'rate');
  for (const protocol of ['chat/completions', 'responses', 'messages']) {
    const r = await new Adapter().complete(s.account, 'cog_test', protocol, { model: protocol === 'messages' ? 'claude-fixture' : 'fixture', input: 'hi', messages: [{ role: 'user', content: 'hi' }] }, AbortSignal.timeout(2000));
    assert.equal(r.status, 429); assert.equal(r.headers.get('retry-after'), '321'); await r.text();
  }
});
test('Connect permission_denied is HTTP 403, not a transient 502', async t => {
  const s = await upstream(t, 'denied');
  const r = await new Adapter().complete(s.account, 'cog_test', 'chat/completions', { model: 'fixture', messages: [{ role: 'user', content: 'hi' }] }, AbortSignal.timeout(2000));
  assert.equal(r.status, 403); await r.text();
});
test('truncated Connect body is not converted into a successful response', async t => {
  const s = await upstream(t, 'truncated');
  const r = await new Adapter().complete(s.account, 'cog_test', 'chat/completions', { model: 'fixture', messages: [{ role: 'user', content: 'hi' }] }, AbortSignal.timeout(2000));
  assert.equal(r.status, 502); assert.match(await r.text(), /EOF/);
});
