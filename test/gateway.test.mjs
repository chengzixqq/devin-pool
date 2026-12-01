import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { randomBytes } from 'node:crypto';
import { Store } from '../src/store.mjs';
import { seal, unseal, retrySeconds } from '../src/core.mjs';
import { createApp, StreamMeter, hasSignedState } from '../src/http.mjs';
import { quotaSnapshot } from '../src/adapter.mjs';

const TOKEN = 'cog_' + 'test_only_not_a_real_token_'.repeat(2);
const config = () => ({ masterKey: randomBytes(32), adminToken: 'admin_' + 'a'.repeat(40), maxBody: 8192, maxResponse: 65536, quotaTtlMs: 3600000, timeoutMs: 1000, autoRefresh: false, upstreamOrigins: ['http://127.0.0.1:9000'] });
const snapshot = () => ({ models: [{ id: 'test-model' }], families: [], windows: [], plan: 'fixture', source: 'test' });
function setup(t) {
  const cfg = config(), store = new Store(':memory:', cfg); t.after(() => store.close());
  const a = store.addAccount({ name: 'A', token: TOKEN }); store.saveSnapshot(a.id, snapshot());
  const key = store.createKey({ name: 'test-key' });
  return { cfg, store, accountId: a.id, token: key.token, key: store.authenticate(key.token) };
}
const request = (overrides = {}) => ({ model: 'test-model', protocol: 'chat/completions', session: 's1', bodyHash: 'test', ...overrides });
const chat = (extra = {}) => ({ model: 'test-model', messages: [{ role: 'user', content: 'hello' }], ...extra });
const answer = () => ({ id: 'chatcmpl-test', object: 'chat.completion', choices: [{ index: 0, message: { role: 'assistant', content: 'hello' }, finish_reason: 'stop' }], usage: { prompt_tokens: 3, completion_tokens: 1, total_tokens: 4 } });
async function app(t, complete) {
  const s = setup(t); let calls = 0;
  const adapter = { probe: async () => snapshot(), complete: async (...args) => { calls++; return complete ? complete(...args) : Response.json(answer()); } };
  const { server } = createApp(s.store, adapter, s.cfg);
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(() => new Promise(resolve => { server.closeAllConnections(); server.close(resolve); }));
  const url = `http://127.0.0.1:${server.address().port}`;
  const call = (path, body, opts = {}) => fetch(url + path, { method: body ? 'POST' : 'GET', headers: { Authorization: `Bearer ${s.token}`, ...(body ? { 'Content-Type': 'application/json' } : {}), ...opts.headers }, body: body ? JSON.stringify(body) : undefined, ...Object.fromEntries(Object.entries(opts).filter(([k]) => k !== 'headers')) });
  return { ...s, call, url, calls: () => calls };
}

test('AES-GCM binds encrypted token to account ID; tampering rejected', () => {
  const k = randomBytes(32), c = seal(k, TOKEN, 'account-a'); assert.equal(unseal(k, c, 'account-a'), TOKEN);
  assert.throws(() => unseal(k, c, 'account-b')); assert.ok(!c.includes(TOKEN));
});
test('import deduplicates and does not store plaintext credentials or passwords', t => {
  const { store, accountId } = setup(t);
  assert.equal(store.addAccount({ name: 'duplicate', token: TOKEN }).duplicate, true);
  assert.equal(store.credential(store.account(accountId)), TOKEN);
  assert.ok(!JSON.stringify(store.accounts()).includes(TOKEN)); assert.ok(!JSON.stringify(store.accounts()).includes('fingerprint'));
});
test('imports and rotations accept explicit tokens and reject password records', t => {
  const { store, accountId } = setup(t);
  const bridge = { name: 'Bridge', adapter: 'openai', base_url: 'http://127.0.0.1:9000/v1' };
  assert.throws(() => store.addAccount({ ...bridge, token: 'fixture-key', password: 'fixture' }));
  assert.throws(() => store.addAccount({ ...bridge, token: 'name@example.test----fixture' }));
  assert.throws(() => store.patchAccount(accountId, { token: TOKEN + '----label----fixture' }));
  assert.throws(() => store.patchAccount(accountId, { password: 'fixture' }));
  assert.equal(store.credential(store.account(accountId)), TOKEN);
  assert.equal(store.accounts().length, 1);
});
test('batch import rolls back all rows on invalid token', t => {
  const { store } = setup(t);
  assert.throws(() => store.importAccounts({ accounts: [{ name: 'B', token: TOKEN + 'b' }, { name: 'bad', token: 'password' }] }));
  assert.equal(store.accounts().length, 1);
});
test('reject non-allowlisted bridge origins and URLs containing credentials', t => {
  const { store } = setup(t);
  for (const url of ['http://169.254.169.254/v1', 'http://user:pass@127.0.0.1:9000/v1'])
    assert.throws(() => store.addAccount({ adapter: 'openai', name: 'bad', token: 'key', base_url: url }));
});
test('group-isolated model discovery and scheduling', t => {
  const { store } = setup(t); store.createGroup({ id: 'other', name: 'Other' });
  const k = store.authenticate(store.createKey({ name: 'other-key', group_id: 'other' }).token);
  assert.deepEqual(store.models(k), []); assert.throws(() => store.acquire(k, request()), /没有可用账号/);
});
test('concurrency leases are atomic and released on finish', t => {
  const { store, key } = setup(t), lease = store.acquire(key, request());
  assert.throws(() => store.acquire(key, request({ session: 's2' })), /没有可用账号/);
  store.finish(lease.id, 'succeeded', 200); assert.ok(store.acquire(key, request({ session: 's2' })));
});
test('account RPM is enforced independently of concurrency', t => {
  const { store, key, accountId } = setup(t); store.patchAccount(accountId, { rpm: 1 });
  const lease = store.acquire(key, request()); store.finish(lease.id, 'succeeded', 200);
  assert.throws(() => store.acquire(key, request({ session: 's2' })), /没有可用账号/);
});
test('idempotency deduplicates while running and after completion', t => {
  const { store, key } = setup(t), r = request({ idempotency: 'once' }), lease = store.acquire(key, r);
  assert.throws(() => store.acquire(key, r), e => e.code === 'duplicate_request'); store.finish(lease.id, 'succeeded', 200);
  assert.throws(() => store.acquire(key, r), e => e.code === 'duplicate_request');
  assert.throws(() => store.acquire(key, { ...r, bodyHash: 'changed' }), e => e.code === 'idempotency_conflict');
});
test('same session stays on same account; blocked session cannot fail over', t => {
  const { store, key, accountId } = setup(t); const b = store.addAccount({ name: 'B', token: TOKEN + 'b' }); store.saveSnapshot(b.id, snapshot());
  const first = store.acquire(key, request()); store.finish(first.id, 'succeeded', 200); store.patchAccount(first.account.id, { enabled: false });
  assert.throws(() => store.acquire(key, request({ signed: true })), e => e.code === 'sticky_unavailable');
  const second = store.acquire(key, request({ session: 's2' })); assert.notEqual(second.account.id, first.account.id);
});
test('signed state without known session is schedulable (relay clients never echo session headers)', t => {
  const { store, key } = setup(t); const lease = store.acquire(key, request({ signed: true })); assert.ok(lease.account);
  assert.equal(hasSignedState({ input: [{ encrypted_content: 'opaque' }] }), true);
});
test('quota 0, stale snapshot, paused account and 401 each prevent scheduling', t => {
  const { store, key, accountId } = setup(t);
  store.saveSnapshot(accountId, { ...snapshot(), windows: [{ name: 'acu', remaining: 0 }] }); assert.deepEqual(store.models(key), []);
  store.saveSnapshot(accountId, snapshot()); store.run('UPDATE accounts SET checked_at=0 WHERE id=?', accountId); assert.deepEqual(store.models(key), []);
  store.saveSnapshot(accountId, snapshot()); store.markFailure(accountId, 401); assert.deepEqual(store.models(key), []);
});
test('429 cools the seat only, never opens an origin-wide breaker; Retry-After parsing is preserved', t => {
  const { store, key, accountId } = setup(t), b = store.addAccount({ name: 'B', token: TOKEN + 'b' }); store.saveSnapshot(b.id, snapshot());
  store.markFailure(accountId, 429, 600);
  // one seat cooling down must not take the pool's other seats with it
  assert.deepEqual(store.models(key).map(m => m.id), ['test-model']);
  assert.equal(store.overview().breakers?.length ?? 0, 0);
  const alone = setup(t); alone.store.markFailure(alone.accountId, 429, 600);
  assert.deepEqual(alone.store.models(alone.key).map(m => m.id), []);
  assert.equal(retrySeconds('120'), 120); assert.equal(retrySeconds(new Date(200000).toUTCString(), 100000), 100);
});
test('restart recovery marks in-flight request unknown without permitting duplicate replay', t => {
  const { store, key } = setup(t); store.acquire(key, request({ idempotency: 'crash' })); store.recover();
  assert.equal(store.recent()[0].status, 'unknown'); assert.equal(store.overview().active, 0);
  assert.throws(() => store.acquire(key, request({ idempotency: 'crash' })), /unknown/);
});
test('missing quota percent with reset is zero only on quota billing plans', () => {
  const p = { planInfo: { billingStrategy: 'BILLING_STRATEGY_QUOTA' }, weeklyQuotaResetAtUnix: '10000' };
  assert.equal(quotaSnapshot({ planStatus: p }).windows[0].remaining, 0);
  assert.equal(quotaSnapshot({ planStatus: { ...p, planInfo: {} } }).windows.length, 0);
});
test('quota-exhausted account exposes only models explicitly marked free; ACU caps still apply', t => {
  const { store, key, accountId } = setup(t);
  store.saveSnapshot(accountId, { ...snapshot(), models: [{ id: 'free-model', free: true }, { id: 'paid-model', free: false }], windows: [{ name: 'acu', remaining: 0 }] });
  assert.deepEqual(store.models(key).map(m => m.id), ['free-model']);
  const lease = store.acquire(key, request({ model: 'free-model' })); store.finish(lease.id, 'succeeded', 200);
  assert.throws(() => store.acquire(key, request({ model: 'paid-model', session: 'paid' })), /没有可用账号/);
});
test('Free plan with 100% quota and a full catalog cannot advertise premium models', t => {
  const { store, key, accountId } = setup(t);
  store.saveSnapshot(accountId, { ...snapshot(), plan: 'Free', models: [{ id: 'free-model', free: true }, { id: 'premium-model', free: false }], windows: [{ name: 'weekly', remaining: 100 }] });
  assert.deepEqual(store.models(key).map(x => x.id), ['free-model']);
  assert.throws(() => store.acquire(key, request({ model: 'premium-model' })), /没有可用账号/);
});
test('stream meter handles UTF-8, split chunks, errors and usage', () => {
  const m = new StreamMeter('chat/completions'), b = Buffer.from('data: {"choices":[{"delta":{"content":"好"}}]}\n\ndata: {"usage":{"total_tokens":4}}\n\ndata: [DONE]\n\n');
  for (const c of b) m.feed(Uint8Array.of(c)); assert.equal(m.done, true); assert.equal(m.usage.total_tokens, 4);
  m.feed(Buffer.from('data: {"error":{"code":429}}\n\n')); assert.equal(m.error, 429);
});
test('HTTP admin endpoints reject downstream API keys and no-auth callers', async t => {
  const s = await app(t); assert.equal((await s.call('/api/admin/accounts')).status, 401);
  assert.equal((await fetch(s.url + '/v1/models')).status, 401);
  const r = await s.call('/api/admin/accounts', null, { headers: { Authorization: 'Bearer ' + s.cfg.adminToken } });
  assert.equal(r.status, 200); assert.ok(!(await r.text()).includes(TOKEN));
});
test('quota page loads its own module under the existing CSP, quota data stays behind admin auth', async t => {
  const s = await app(t);
  const html = await s.call('/');
  assert.match(html.headers.get('content-security-policy'), /script-src 'self'/);
  assert.match(await html.text(), /id="panel-quota"/);
  const module = await s.call('/quota.js');
  assert.equal(module.status, 200); assert.match(module.headers.get('content-type'), /text\/javascript/);
  assert.equal((await s.call('/api/admin/accounts')).status, 401);
});
test('HTTP JSON completion and idempotency work end-to-end', async t => {
  const s = await app(t), opts = { headers: { 'Idempotency-Key': 'once' } };
  const r = await s.call('/v1/chat/completions', chat(), opts); assert.equal(r.status, 200); assert.ok(r.headers.get('x-pool-session'));
  assert.equal((await r.json()).choices[0].message.content, 'hello');
  assert.equal((await s.call('/v1/chat/completions', chat(), opts)).status, 409);
  assert.equal(s.calls(), 1); assert.equal(s.store.recent()[0].status, 'succeeded'); assert.equal(s.store.overview().active, 0);
});
test('HTTP streaming forwards real SSE without buffering and records usage', async t => {
  const data = `data: ${JSON.stringify({ choices: [{ delta: { content: 'ok' } }], usage: { total_tokens: 4 } })}\n\ndata: [DONE]\n\n`;
  const s = await app(t, async () => new Response(data, { headers: { 'Content-Type': 'text/event-stream' } }));
  const r = await s.call('/v1/chat/completions', chat({ stream: true })); assert.equal(await r.text(), data);
  assert.equal(s.store.recent()[0].status, 'succeeded'); assert.equal(s.store.overview().active, 0);
});
test('HTTP upstream auth error isolates account and never retries', async t => {
  const s = await app(t, async () => new Response('sensitive upstream error', { status: 401 }));
  const r = await s.call('/v1/chat/completions', chat()); assert.equal(r.status, 401); assert.ok(!(await r.text()).includes('sensitive'));
  assert.equal(s.calls(), 1); assert.equal(s.store.account(s.accountId).status, 'auth_error');
});
test('HTTP Retry-After survives gateway; origin is cooled', async t => {
  const s = await app(t, async () => new Response('{}', { status: 429, headers: { 'Retry-After': '300' } }));
  const r = await s.call('/v1/chat/completions', chat()); assert.equal(r.status, 429); assert.equal(r.headers.get('retry-after'), '300');
  assert.equal(s.calls(), 1); assert.equal(s.store.overview().ready, 0);
});
const geminiBody = { contents: [{ role: 'user', parts: [{ text: 'hello' }] }] };
const geminiPath = '/v1beta/models/test-model:generateContent';
test('Gemini 429 starts a cooldown, emits bounded diagnostics and never replays', async t => {
  const s = await app(t, async () => Response.json({ error: { message: 'Too many concurrent requests; fixture-private' } },
    { status: 429, headers: { 'Retry-After': '121', 'X-Magpie-Sign-In': 'kept' } }));
  const r = await s.call(geminiPath, geminiBody);
  assert.equal(r.status, 429); assert.equal(r.headers.get('x-gateway-backoff'), 'provider-cooldown-v1');
  assert.equal(r.headers.get('retry-after'), '121'); assert.ok(r.headers.get('x-request-id'));
  const raw = await r.text(); assert.ok(!raw.includes('fixture-private'));
  assert.equal(JSON.parse(raw).error.details[0].retryDelay, '121s');
  assert.equal(s.store.get('SELECT action FROM audit WHERE target=? AND action LIKE ?',r.headers.get('x-request-id'),'gemini.provider_limit.%').action,'gemini.provider_limit.concurrency');
  const next = await s.call('/v1beta/models/test-model:streamGenerateContent?alt=sse', geminiBody);
  assert.equal(next.status, 503);
  assert.equal((await next.json()).error.status, 'UNAVAILABLE');
  assert.equal(s.calls(), 1); assert.equal(s.store.recent().length, 1);
});
test('Exhausted Gemini quota is terminal 503, not an upstream 429 or a lease', async t => {
  const s = await app(t);
  s.store.saveSnapshot(s.accountId, { ...snapshot(), windows: [{ name: 'acu', remaining: 0 }] });
  const r = await s.call(geminiPath, geminiBody);
  assert.equal(r.status, 503); assert.equal(r.headers.get('x-gateway-backoff'), 'pool-unavailable-v1');
  assert.equal(r.headers.get('retry-after'), null);
  assert.equal((await r.json()).error.status, 'UNAVAILABLE');
  assert.equal(s.calls(), 0); assert.equal(s.store.recent().length, 0);
});
test('Gemini SSE rate limit is recorded as 429 and prevents further upstream work', async t => {
  const s = await app(t, async () => new Response('data: {"choices":[{"delta":{"content":"partial"}}]}\n\ndata: {"error":{"code":429,"message":"requests per minute"}}\n\n', { headers: { 'Content-Type': 'text/event-stream' } }));
  const r = await s.call('/v1beta/models/test-model:streamGenerateContent?alt=sse', geminiBody);
  assert.match(await r.text(), /"status":"RESOURCE_EXHAUSTED"/);
  assert.equal(s.store.recent()[0].http_status, 429);
  const next = await s.call(geminiPath, geminiBody); assert.equal(next.status, 503); await next.text();
  assert.equal(s.calls(), 1);
});
test('mid-stream error is recorded as failed, not HTTP 200 success', async t => {
  const s = await app(t, async () => new Response('data: {"choices":[]}\n\ndata: {"error":{"code":429}}\n\n', { headers: { 'Content-Type': 'text/event-stream' } }));
  await (await s.call('/v1/chat/completions', chat({ stream: true }))).text();
  assert.equal(s.store.recent()[0].status, 'failed'); assert.equal(s.store.recent()[0].http_status, 429); assert.equal(s.store.overview().active, 0);
});
test('SSE without completion marker records incomplete stream, not success', async t => {
  const s = await app(t, async () => new Response('data: {"choices":[{"delta":{"content":"partial"}}]}\n\n', { headers: { 'Content-Type': 'text/event-stream' } }));
  const text = await (await s.call('/v1/chat/completions', chat({ stream: true }))).text();
  assert.ok(text.includes('incomplete_stream')); assert.equal(s.store.recent()[0].status, 'failed');
});
test('oversize, malformed and unsupported request features never call upstream', async t => {
  const s = await app(t);
  assert.equal((await s.call('/v1/chat/completions', chat({ n: 2 }))).status, 400);
  assert.equal((await s.call('/v1/responses', { model: 'test-model', input: 'hi', previous_response_id: 'resp_1' })).status, 400);
  assert.equal((await s.call('/v1/chat/completions', chat({ messages: [{ role: 'user', content: 'x'.repeat(20000) }] }))).status, 413);
  assert.equal(s.calls(), 0);
});
test('client cancellation aborts upstream and releases account lease', async t => {
  let aborted = false;
  const s = await app(t, async (_a, _k, _p, _b, signal) => new Response(new ReadableStream({
    start(controller) { controller.enqueue(Buffer.from('data: {"choices":[{"delta":{"content":"start"}}]}\n\n')); signal.addEventListener('abort', () => { aborted = true; controller.error(new Error('aborted')); }, { once: true }); },
  }), { headers: { 'Content-Type': 'text/event-stream' } }));
  const ac = new AbortController(), r = await s.call('/v1/chat/completions', chat({ stream: true }), { signal: ac.signal });
  await r.body.getReader().read(); ac.abort(); await new Promise(r => setTimeout(r, 70));
  assert.equal(aborted, true); assert.equal(s.store.overview().active, 0); assert.equal(s.store.recent()[0].status, 'unknown');
});
test('cross-origin admin POST is rejected even with valid token', async t => {
  const s = await app(t); const r = await s.call('/api/admin/keys', { name: 'bad' }, { headers: { Authorization: 'Bearer ' + s.cfg.adminToken, Origin: 'https://other.invalid' } });
  assert.equal(r.status, 403);
});
test('revoked client key immediately loses access', async t => {
  const s = await app(t); s.store.revokeKey(s.key.id); assert.equal((await s.call('/v1/models')).status, 401);
});
test('sealed continuation routes to the originating account without any session header', async t => {
  const s = await app(t, async () => Response.json({ id: 'resp_x', object: 'response', created_at: 0, model: 'test-model', status: 'completed',
    output: [{ type: 'reasoning', id: 'rs_1', encrypted_content: 'dvrs1_sealed-state-from-turn-1', summary: [] }, { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'ok' }] }],
    usage: { input_tokens: 1, output_tokens: 1, total_tokens: 2 } }));
  // A second seat is added after the first turn: without sealed affinity the
  // continuation would prefer it (least recently used), corrupting the state.
  const first = await s.call('/v1/responses', { model: 'test-model', input: 'hi' });
  assert.equal(first.status, 200); await first.text();
  const b = s.store.addAccount({ name: 'B', token: TOKEN + 'b' }); s.store.saveSnapshot(b.id, snapshot());
  const cont = await s.call('/v1/responses', { model: 'test-model', input: [
    { type: 'reasoning', encrypted_content: 'dvrs1_sealed-state-from-turn-1' },
    { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'again' }] },
  ] });
  assert.equal(cont.status, 200); await cont.text();
  const rows = s.store.recent();
  assert.equal(rows.length, 2);
  assert.equal(rows[0].account_id, rows[1].account_id);
});
