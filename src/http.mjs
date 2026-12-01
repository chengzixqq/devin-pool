import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { Fault, assert, text, hash, equal, retrySeconds } from './core.mjs';
import { limitedBody } from './adapter.mjs';
import { BACKOFF_HEADER, BACKOFF_MARKER, UNAVAILABLE_MARKER, providerBackoff, googleBackoff, limitKind } from './backoff.mjs';
import { Prober } from './probe.mjs';
import { geminiToChat, chatToGemini, parseModelAction, sseToGemini, countTokens } from './gemini.mjs';

export async function jsonBody(req, limit) {
  if (Number(req.headers['content-length']) > limit) throw new Fault(413, 'body_too_large', '请求体过大');
  assert((req.headers['content-type'] || '').includes('application/json'), 'Content-Type 必须为 application/json', 415);
  const chunks = []; let bytes = 0;
  for await (const b of req) { bytes += b.length; if (bytes > limit) throw new Fault(413, 'body_too_large', '请求体过大'); chunks.push(b); }
  let obj;
  try { obj = JSON.parse(Buffer.concat(chunks).toString()); } catch { throw new Fault(400, 'invalid_json', '无效 JSON'); }
  assert(obj && typeof obj === 'object' && !Array.isArray(obj), '请求必须为 JSON 对象');
  return obj;
}
function json(res, status, data, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
  res.end(JSON.stringify(data));
}
function sendGeminiBackoff(res, fault) {
  if (!res.hasHeader('X-Request-ID')) res.setHeader('X-Request-ID', randomUUID());
  json(res, 429, googleBackoff(fault), { 'Retry-After': String(fault.retryAfter), [BACKOFF_HEADER]: BACKOFF_MARKER });
}

// Only inspect the codec's already-materialized error response. Never wait for
// an unbounded provider body or log its text, credentials, headers or prompts.
async function codecLimitKind(response) {
  if (!response.headers.has('x-magpie-sign-in')) return 'unspecified';
  try { return limitKind(JSON.parse((await limitedBody(response, 8192)).toString()).error); }
  catch { return 'unspecified'; }
}
export function validateChat(body, protocol) {
  text(body.model, 'model', 200);
  if (protocol === 'messages') assert(/^claude[-_]/i.test(body.model), 'Messages 接口仅支持 Claude 模型');
  if (body.stream !== undefined) assert(typeof body.stream === 'boolean', 'stream 必须为布尔值');
  assert(body.n === undefined || body.n === 1, '只支持 n=1');
  for (const key of ['max_tokens', 'max_completion_tokens', 'max_output_tokens']) if (body[key] !== undefined)
    assert(Number.isInteger(body[key]) && body[key] > 0 && body[key] <= 1000000, `${key} 范围为 1–1000000`);
  if (protocol === 'responses') {
    assert(!body.previous_response_id && !body.background && body.store !== true, '暂不支持 previous_response_id / background / store:true；请发送完整历史并设置 store:false');
    assert(typeof body.input === 'string' || Array.isArray(body.input), 'Responses 需要 input');
  } else {
    assert(Array.isArray(body.messages) && body.messages.length > 0 && body.messages.length <= 10000, 'messages 应为非空数组');
    for (const m of body.messages) assert(m && typeof m.role === 'string' && ['system', 'developer', 'user', 'assistant', 'tool', 'function'].includes(m.role), 'messages.role 不合法');
  }
  if (body.tools !== undefined) assert(Array.isArray(body.tools) && body.tools.length <= 1024, 'tools 应为数组且最多 1024 项');
}
export function hasSignedState(value, depth = 0) {
  assert(depth < 80, 'JSON 嵌套过深');
  if (!value || typeof value !== 'object') return false;
  return Object.entries(value).some(([k, v]) => (['encrypted_content', 'reasoning_signature', 'signature', 'devin_thinking'].includes(k) && Boolean(v)) || hasSignedState(v, depth + 1));
}
// First encrypted_content anywhere in the request body, in document order.
// Responses continuations carry earlier turns' reasoning items ahead of the
// newer ones, so the first hit is the oldest sealed state — the one account
// key that every turn in the conversation can be routed back to.
export function firstEncryptedContent(value, depth = 0) {
  if (depth >= 80 || !value || typeof value !== 'object') return null;
  if (typeof value.encrypted_content === 'string' && value.encrypted_content) return value.encrypted_content;
  for (const v of Object.values(value)) {
    if (v && typeof v === 'object') {
      const found = firstEncryptedContent(v, depth + 1);
      if (found) return found;
    }
  }
  return null;
}
export function allEncryptedContent(value, out = [], depth = 0) {
  if (depth >= 80 || !value || typeof value !== 'object') return out;
  if (typeof value.encrypted_content === 'string' && value.encrypted_content) out.push(value.encrypted_content);
  for (const v of Object.values(value)) if (v && typeof v === 'object') allEncryptedContent(v, out, depth + 1);
  return out;
}
export class StreamMeter {
  constructor(protocol) { this.protocol = protocol; this.buffer = ''; this.decoder = new TextDecoder(); this.done = false; this.error = null; this.usage = null; this.sealed = []; }
  record(obj) {
    if (obj.error || obj.type === 'error' || obj.type === 'response.failed') {
      const s = Number(obj.error?.code || obj.code); this.error = s >= 400 && s <= 599 ? s : 502;
    }
    if (obj.usage) this.usage = { ...(this.usage || {}), ...obj.usage };
    if (obj.message?.usage) this.usage = { ...(this.usage || {}), ...obj.message.usage };
    if (obj.response?.usage) this.usage = obj.response.usage;
    for (const s of allEncryptedContent(obj)) if (!this.sealed.includes(s)) this.sealed.push(s);
    if (['response.completed', 'response.incomplete', 'message_stop'].includes(obj.type)) this.done = true;
  }
  feed(bytes) {
    this.buffer += this.decoder.decode(bytes, { stream: true });
    if (this.buffer.length > 4 * 1024 * 1024) throw new Fault(502, 'sse_frame_too_large', 'SSE 帧过大');
    let i;
    while ((i = this.buffer.indexOf('\n')) >= 0) {
      const line = this.buffer.slice(0, i).replace(/\r$/, ''); this.buffer = this.buffer.slice(i + 1);
      if (!line.startsWith('data:')) continue;
      const data = line.slice(5).trim();
      if (data === '[DONE]') { this.done = true; continue; }
      if (!data) continue;
      let obj; try { obj = JSON.parse(data); } catch { throw new Fault(502, 'malformed_sse', '上游 SSE JSON 不合法'); }
      this.record(obj);
    }
  }
}
export function createApp(store, adapter, config) {
  const probe = new Prober(store, adapter);
  const assets = new Map([
    ['/', ['text/html; charset=utf-8', readFileSync(new URL('../public/index.html', import.meta.url))]],
    ['/app.js', ['text/javascript; charset=utf-8', readFileSync(new URL('../public/app.js', import.meta.url))]],
    ['/quota.js', ['text/javascript; charset=utf-8', readFileSync(new URL('../public/quota.js', import.meta.url))]],
    ['/style.css', ['text/css; charset=utf-8', readFileSync(new URL('../public/style.css', import.meta.url))]],
  ]);
  const failures = new Map();
  function auth(req, admin) {
    const queryKey = admin ? '' : (new URL(req.url, 'http://x').searchParams.get('key') || '');
    const token = req.headers.authorization?.replace(/^Bearer\s+/i, '')
      || (admin ? '' : req.headers['x-api-key'])
      || (admin ? '' : req.headers['x-goog-api-key'])
      || queryKey
      || '';
    const peer = req.socket.remoteAddress || 'unknown', now = Date.now(), bucket = failures.get(peer);
    if (bucket && bucket.until > now && bucket.count >= 20) throw new Fault(429, 'auth_rate_limit', '鉴权尝试过多', 60);
    const key = admin ? (config.verifyAdminToken ? config.verifyAdminToken(token) : equal(token, config.adminToken)) : store.authenticate(token);
    if (!key) {
      if (failures.size > 1000) failures.delete(failures.keys().next().value);
      failures.set(peer, { count: bucket?.until > now ? bucket.count + 1 : 1, until: now + 60000 });
      throw new Fault(401, 'unauthorized', '缺少或无效的 Bearer API key');
    }
    return key;
  }
  async function gateway(req, res, protocol, key) {
    const body = await jsonBody(req, config.maxBody); validateChat(body, protocol);
    const signed = hasSignedState(body);
    // Sealed reasoning state is encrypted with the originating account's key:
    // only that account can replay it. Relays don't echo our session header,
    // so derive the affinity key from the oldest sealed state itself — it is
    // present verbatim in every continuation of the same conversation.
    const sealed = firstEncryptedContent(body);
    const session = req.headers['x-session-id'] || req.headers['x-pool-session'] || (sealed ? 'sealed:' + hash(sealed) : randomUUID());
    text(session, 'X-Session-ID', 200);
    const idempotency = req.headers['idempotency-key']; if (idempotency) text(idempotency, 'Idempotency-Key', 200);
    const lease = store.acquire(key, { model: body.model, protocol, session, signed, idempotency, bodyHash: hash(JSON.stringify(body)) });
    const controller = new AbortController(), timer = setTimeout(() => controller.abort(new Error('deadline')), config.timeoutMs);
    const disconnect = () => { if (!res.writableFinished) controller.abort(new Error('client_disconnected')); };
    res.on('close', disconnect); req.on('aborted', disconnect);
    const meter = new StreamMeter(protocol);
    let result = 'failed', status = 502, upstream;
    res.setHeader('X-Request-ID', lease.id); res.setHeader('X-Pool-Session', session);
    res.setHeader('X-Usage-Source', 'adapter-reported-not-billing');
    try {
      upstream = await adapter.complete(lease.account, store.credential(lease.account), protocol, body, controller.signal);
      if (!upstream.ok) {
        status = upstream.status;
        const retry = retrySeconds(upstream.headers.get('retry-after'));
        store.markFailure(lease.account.id, status, retry);
        await upstream.body?.cancel();
        throw new Fault(status, 'upstream_error', `上游返回 ${status}；未自动换号或重放，请用 X-Request-ID 查审计`, status === 429 ? retry : 0);
      }
      if (body.stream) {
        assert(upstream.headers.get('content-type')?.includes('text/event-stream'), '上游未返回 SSE', 502, 'invalid_upstream');
        res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache, no-transform', 'X-Accel-Buffering': 'no' });
        let size = 0;
        for await (const chunk of upstream.body) {
          size += chunk.length; assert(size <= config.maxResponse, '流式响应超过限制', 502);
          meter.feed(chunk);
          if (controller.signal.aborted) throw controller.signal.reason;
          if (!res.write(chunk)) await once(res, 'drain', { signal: controller.signal });
        }
        if (meter.error) { status = meter.error; store.markFailure(lease.account.id, status); }
        else { assert(meter.done, '上游流中断且没有完成事件', 502, 'incomplete_stream'); status = 200; result = 'succeeded'; }
        res.end();
        if (result === 'succeeded') for (const s of meter.sealed) store.bindSealed(key.id, s, lease.account.id);
      } else {
        let data;
        try { data = JSON.parse((await limitedBody(upstream, config.maxResponse)).toString()); }
        catch (e) { throw e instanceof Fault ? e : new Fault(502, 'invalid_upstream', '上游不是有效 JSON'); }
        meter.record(data);
        assert(!meter.error, '上游响应携带错误', meter.error || 502, 'upstream_error');
        const valid = protocol === 'chat/completions' ? Array.isArray(data.choices) && data.choices.length > 0 : protocol === 'responses' ? data.object === 'response' && Array.isArray(data.output) : data.type === 'message' && Array.isArray(data.content);
        assert(valid, '上游响应结构不合法', 502, 'invalid_upstream');
        status = 200; result = 'succeeded'; json(res, 200, data);
        for (const s of meter.sealed) store.bindSealed(key.id, s, lease.account.id);
      }
    } catch (e) {
      const aborted = controller.signal.aborted;
      status = aborted ? (controller.signal.reason?.message === 'deadline' ? 504 : 499) : e.status || 502;
      if (aborted) result = 'unknown';
      // Transport interruptions can have consumed upstream quota. Never replay automatically.
      if (!upstream || upstream.ok) if (status >= 500) store.markFailure(lease.account.id, status);
      if (!res.destroyed) {
        const error = { message: e instanceof Fault ? e.message : '上游连接中断或请求超时；未重放', type: 'gateway_error', code: e.code || 'upstream_interrupted', request_id: lease.id };
        if (res.headersSent) res.end(`event: error\ndata: ${JSON.stringify({ type: 'error', error })}\n\n`);
        else json(res, status === 499 ? 502 : status, { error }, e.retryAfter ? { 'Retry-After': String(e.retryAfter) } : {});
      }
    } finally {
      clearTimeout(timer); controller.abort(); res.off('close', disconnect); req.off('aborted', disconnect);
      try { if (!upstream?.body?.locked) await upstream?.body?.cancel(); } catch {}
      store.finish(lease.id, result, status, meter.usage);
    }
  }
  async function geminiGateway(req, res, g, key) {
    const body = await jsonBody(req, config.maxBody);
    const session = req.headers['x-session-id'] || req.headers['x-pool-session'] || randomUUID();
    const chatBody = geminiToChat(g.model, body);
    chatBody.stream = g.stream;
    let lease;
    try { lease = store.acquire(key, { model: g.model, protocol: 'gemini', session, signed: false, idempotency: req.headers['idempotency-key'], bodyHash: hash(JSON.stringify(body)) }); }
    catch (e) {
      if (e instanceof Fault && e.code === 'provider_cooldown') return sendGeminiBackoff(res, e);
      if (e instanceof Fault && ['pool_unavailable', 'sticky_unavailable'].includes(e.code)) {
        res.setHeader('X-Request-ID', randomUUID());
        return json(res, 503, { error: { code: 503, status: 'UNAVAILABLE', message: '此模型暂时没有可用的上游资源。' } }, { [BACKOFF_HEADER]: UNAVAILABLE_MARKER });
      }
      throw e;
    }
    const controller = new AbortController();
    // Gemini 长思考：只在持续无输出的空闲状态下才超时。流式路径每收到一个
    // 上游事件就重置计时；非流式没有进度信号，给一个宽限上限（至少 100 分钟）。
    let timer = setTimeout(() => controller.abort(new Error('deadline')), config.timeoutMs);
    const arm = (ms = config.timeoutMs) => { clearTimeout(timer); timer = setTimeout(() => controller.abort(new Error('deadline')), ms); };
    const disconnect = () => { if (!res.writableFinished) controller.abort(new Error('client_disconnected')); };
    res.on('close', disconnect); req.on('aborted', disconnect);
    const meter = new StreamMeter('chat/completions');
    let result = 'failed', status = 502, upstream;
    res.setHeader('X-Request-ID', lease.id); res.setHeader('X-Pool-Session', session);
    try {
      upstream = await adapter.complete(lease.account, store.credential(lease.account), 'chat/completions', chatBody, controller.signal);
      if (!upstream.ok) {
        status = upstream.status;
        const retry = retrySeconds(upstream.headers.get('retry-after'));
        store.markFailure(lease.account.id, status, retry);
        if (status === 429) throw providerBackoff(retry, await codecLimitKind(upstream));
        await upstream.body?.cancel();
        throw new Fault(status, 'upstream_error', `上游返回 ${status}`, 0);
      }
      let data;
      if (chatBody.stream) {
        // Gemini SSE events (or the standard JSON array without alt=sse).
        assert(upstream.headers.get('content-type')?.includes('text/event-stream'), '上游未返回 SSE', 502, 'invalid_upstream');
        const sse = new URL(req.url, 'http://localhost').searchParams.get('alt') === 'sse';
        res.writeHead(200, { 'Content-Type': sse ? 'text/event-stream; charset=utf-8' : 'application/json', 'Cache-Control': 'no-cache, no-transform', 'X-Accel-Buffering': 'no' });
        res.flushHeaders();
        let first = true;
        if (!sse) res.write('[');
        // Long thinking phases can leave the upstream silent for minutes; relay
        // chains (sub2api, nginx, Cloudflare) cut idle streams well before the
        // gateway's own deadline. Emit SSE comment heartbeats so every hop sees
        // the connection as active. Comments carry no data and are ignored by
        // spec-compliant SSE parsers. Only valid in alt=sse framing — the JSON
        // array variant cannot interleave anything, so it stays heartbeat-free.
        if (sse) {
          const events = sseToGemini(g.model, upstream.body, config.maxResponse, u => { meter.usage = { ...(meter.usage || {}), ...u }; });
          const HEARTBEAT_MS = 15000;
          let pending;
          const next = () => { pending = events.next(); return pending; };
          let waiting = next();
          for (;;) {
            let beat;
            const timeout = new Promise(r => { beat = setTimeout(() => r('beat'), HEARTBEAT_MS); });
            const winner = await Promise.race([waiting, timeout]);
            clearTimeout(beat);
            if (winner === 'beat') {
              arm();
              if (!res.write(': keepalive\n\n')) await once(res, 'drain', { signal: controller.signal });
              continue;
            }
            const { value: event, done: end } = winner;
            if (end) break;
            arm();
            if (!res.write(`data: ${JSON.stringify(event)}\n\n`)) await once(res, 'drain', { signal: controller.signal });
            waiting = next();
          }
        } else {
          for await (const event of sseToGemini(g.model, upstream.body, config.maxResponse, u => { meter.usage = { ...(meter.usage || {}), ...u }; })) {
            arm();
            if (!res.write(`${first ? '' : ','}${JSON.stringify(event)}`)) await once(res, 'drain', { signal: controller.signal });
            first = false;
          }
        }
        status = 200; result = 'succeeded';
        res.end(sse ? '' : ']');
      } else {
        arm(Math.max(config.timeoutMs, 100 * 60 * 1000));
        try { data = JSON.parse((await limitedBody(upstream, config.maxResponse)).toString()); }
        catch { throw new Fault(502, 'invalid_upstream', '上游不是有效 JSON'); }
        meter.record(data);
        if (meter.error === 429) throw providerBackoff(upstream.headers.get('retry-after'), limitKind(data.error));
        assert(!meter.error, '上游响应携带错误', meter.error || 502);
        assert(Array.isArray(data.choices) && data.choices.length, '上游响应结构不合法', 502);
        status = 200; result = 'succeeded';
        json(res, 200, chatToGemini(g.model, data));
      }
    } catch (e) {
      const aborted = controller.signal.aborted;
      status = aborted ? (controller.signal.reason?.message === 'deadline' ? 504 : 499) : e.status || 502;
      if (aborted) result = 'unknown';
      const backoff = e instanceof Fault && e.code === 'provider_cooldown';
      if (backoff) {
        // A logical 429 can also arrive in HTTP 200 JSON or in an SSE error frame.
        // The non-2xx branch has already recorded its cooldown.
        if (upstream?.ok) store.markFailure(lease.account.id, 429, e.retryAfter);
        store.audit(`gemini.provider_limit.${e.limitKind}`, lease.id, 'system');
      } else if ((!upstream || upstream.ok) && status >= 500) store.markFailure(lease.account.id, status);
      if (!res.destroyed) {
        const error = { message: e.message || '上游连接中断', code: e.code || 'upstream_interrupted' };
        if (res.headersSent) {
          if (new URL(req.url, 'http://localhost').searchParams.get('alt') === 'sse') res.end(`event: error\ndata: ${JSON.stringify(backoff ? googleBackoff(e) : { error })}\n\n`);
          else res.destroy();
        } else if (backoff && !aborted) sendGeminiBackoff(res, e);
        else json(res, status === 499 ? 502 : status, { error });
      }
    } finally {
      clearTimeout(timer); controller.abort(); res.off('close', disconnect); req.off('aborted', disconnect);
      try { if (!upstream?.body?.locked) await upstream?.body?.cancel(); } catch {}
      store.finish(lease.id, result, status, meter.usage);
    }
  }
  const server = createServer(async (req, res) => {
    res.setHeader('X-Content-Type-Options', 'nosniff'); res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    try {
      const path = new URL(req.url, 'http://localhost').pathname;
      if (req.method === 'GET' && assets.has(path)) {
        const [type, body] = assets.get(path); res.writeHead(200, { 'Content-Type': type, 'Cache-Control': 'no-cache' }); return res.end(body);
      }
      if (req.method === 'GET' && path === '/healthz') return json(res, 200, { status: 'ok', version: '0.1.0' });
      if (path.startsWith('/api/admin/') || path === '/metrics') {
        auth(req, true);
        const origin = req.headers.origin;
        if (origin) assert(new URL(origin).host === req.headers.host, '拒绝跨站管理请求', 403);
        if (req.method === 'GET') {
          if (path === '/api/admin/overview') return json(res, 200, store.overview());
          if (path === '/api/admin/accounts') return json(res, 200, store.accounts());
          if (path === '/api/admin/keys') return json(res, 200, store.keys());
          if (path === '/api/admin/requests') return json(res, 200, store.recent());
          if (path === '/api/admin/audit') return json(res, 200, store.all('SELECT * FROM audit ORDER BY id DESC LIMIT 100'));
          if (path === '/metrics') {
            const o = store.overview(); res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4' });
            return res.end(`devin_pool_accounts ${o.accounts}\ndevin_pool_ready ${o.ready}\ndevin_pool_inflight ${o.active}\ndevin_pool_requests_total ${o.requests}\n`);
          }
        }
        const id = path.split('/')[4];
        if (req.method === 'DELETE' && /^\/api\/admin\/keys\/[^/]+$/.test(path)) { store.revokeKey(id); return json(res, 200, { ok: true }); }
        if (req.method === 'POST' && /^\/api\/admin\/accounts\/[^/]+\/probe$/.test(path)) return json(res, 200, await probe.run(id));
        if (['POST', 'PATCH'].includes(req.method)) {
          const body = await jsonBody(req, config.maxBody);
          if (path === '/api/admin/accounts/import' && req.method === 'POST') return json(res, 201, { items: store.importAccounts(body) });
          if (path === '/api/admin/groups' && req.method === 'POST') return json(res, 201, store.createGroup(body));
          if (path === '/api/admin/keys' && req.method === 'POST') return json(res, 201, store.createKey(body));
          if (/^\/api\/admin\/accounts\/[^/]+$/.test(path) && req.method === 'PATCH') return json(res, 200, store.patchAccount(id, body));
        }
      } else if (req.method === 'POST' && path.startsWith('/v1beta/models/')) {
        const g = parseModelAction(path);
        if (g) {
          const key = auth(req, false);
          if (g.action === 'countTokens') return json(res, 200, countTokens(await jsonBody(req, config.maxBody)));
          return await geminiGateway(req, res, g, key);
        }
        throw new Fault(404, 'not_found', '接口不存在');
      } else if (path.startsWith('/v1/')) {
        const key = auth(req, false);
        if (req.method === 'GET' && path === '/v1/models') return json(res, 200, { object: 'list', data: store.models(key) });
        const protocol = path.slice(4);
        if (req.method === 'POST' && ['chat/completions', 'responses', 'messages'].includes(protocol)) return await gateway(req, res, protocol, key);
      }
      throw new Fault(404, 'not_found', '接口不存在');
    } catch (e) {
      if (!res.headersSent && !res.destroyed) json(res, e.status || 500, { error: { message: e instanceof Fault ? e.message : '内部错误，请检查服务状态', code: e.code || 'internal_error', type: 'gateway_error' } }, e.retryAfter ? { 'Retry-After': String(e.retryAfter) } : {});
      else if (!res.destroyed) res.end();
    }
  });
  server.requestTimeout = 30000; server.headersTimeout = 15000;
  server.on('close', () => probe.stop());
  if (config.autoRefresh) probe.start();
  return { server, probe };
}
