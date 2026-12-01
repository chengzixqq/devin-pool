import * as codec from '../vendor/magpie-devin/index.mjs';
import { Fault, retrySeconds, baseURL, isSweRoute, isSweBridge, isFixedSweModel } from './core.mjs';

export const STATUS_RPC = '/exa.seat_management_pb.SeatManagementService/GetUserStatus';
export const MODELS_RPC = '/exa.api_server_pb.ApiServerService/GetCliModelConfigs';
const VERSION = '3000.11.3';

export async function limitedBody(response, limit = 32 * 1024 * 1024) {
  const chunks = []; let size = 0;
  if (!response.body) return Buffer.alloc(0);
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > limit) throw new Fault(502, 'upstream_too_large', '上游响应超过大小限制');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}
async function checked(response) {
  if (!response.ok) {
    await response.body?.cancel();
    throw new Fault(response.status, 'upstream_error', `上游状态 ${response.status}`, retrySeconds(response.headers.get('retry-after')));
  }
  return response;
}
export function quotaSnapshot(user = {}) {
  const p = user.planStatus || {}, info = p.planInfo || {}, windows = [];
  for (const [name, left, reset, hidden] of [
    ['daily', p.dailyQuotaRemainingPercent, p.dailyQuotaResetAtUnix, info.hideDailyQuota],
    ['weekly', p.weeklyQuotaRemainingPercent, p.weeklyQuotaResetAtUnix, info.hideWeeklyQuota],
  ]) {
    if (hidden) continue;
    const at = Number(reset);
    if (left === undefined && !(info.billingStrategy === 'BILLING_STRATEGY_QUOTA' && at > 0)) continue;
    const remaining = Number(left ?? 0);
    if (Number.isFinite(remaining)) windows.push({ name, remaining: Math.min(100, Math.max(0, remaining)), reset_at: Number.isFinite(at) && at > 0 ? at * 1000 : null });
  }
  const acuLimit = Number(p.acuLimit), acuConsumed = Number(p.acuConsumed ?? 0);
  if (acuLimit > 0 && Number.isFinite(acuConsumed)) windows.push({ name: 'acu', remaining: Math.max(0, 100 * (1 - acuConsumed / acuLimit)), reset_at: null });
  const expires = typeof p.planEnd === 'string' ? Date.parse(p.planEnd) : Number(p.planEnd) * 1000;
  return { plan: String(info.planName || user.teamsTier || 'unknown'), windows, expires_at: Number.isFinite(expires) && expires > 0 ? expires : null,
    acu_limit: acuLimit > 0 ? acuLimit : null, acu_consumed: acuLimit > 0 ? acuConsumed : null };
}
export class Adapter {
  // Tests may inject a transport. Production uses the native fetch implementation.
  constructor(fetcher = null, config = {}) { this.fetcher = fetcher; this.config = config; }
  async call(account, url, init = {}) {
    if (isSweBridge(this.config.sweRoute, account)) {
      const base = baseURL(account.base_url, this.config);
      const u = new URL(base);
      if (u.protocol !== 'https:' && !['127.0.0.1', '[::1]'].includes(u.hostname)) throw new Fault(400, 'insecure_upstream', 'SWE 固定上游必须使用 HTTPS（回环测试除外）');
      if (url !== base + '/responses' && url !== base + '/models') throw new Fault(400, 'unsupported_protocol', 'SWE 专用上游只允许 Responses 和模型核验');
      // Native fetch supplies a WHATWG body (getReader/cancel) for both JSON and SSE.
      // Keep credentials on the configured origin.
      return fetch(url, { ...init, redirect: 'error' });
    }
    if (this.fetcher) return this.fetcher(account, url, init);
    return fetch(url, init);
  }
  async probe(account, token, signal) {
    const get = async (path, init = {}) => checked(await this.call(account, account.base_url + path, { ...init, signal, redirect: 'error' }));
    if (account.adapter === 'openai') {
      const res = await get('/models', { headers: { Authorization: `Bearer ${token}` } });
      const body = JSON.parse((await limitedBody(res, 4 * 1024 * 1024)).toString());
      const fixed = isSweBridge(this.config.sweRoute, account);
      const models = (Array.isArray(body?.data) ? body.data : []).filter(m => typeof m?.id === 'string' && (!fixed || isFixedSweModel(m.id))).map(m => ({ id: m.id }));
      if (!models.length) throw new Fault(502, 'empty_models', fixed ? '固定上游 /models 未列出已配置的 SWE 基础型号' : '兼容上游未返回模型列表');
      return { plan: 'bridge', windows: [], models, families: [], source: 'upstream/models' };
    }
    const res = await get(STATUS_RPC, { method: 'POST', headers: { 'Content-Type': 'application/json', 'Connect-Protocol-Version': '1' },
      body: JSON.stringify({ metadata: { ideName: 'devin-cli', ideVersion: VERSION, extensionName: 'devin-cli', extensionVersion: VERSION, apiKey: token, locale: 'en', os: process.platform } }) });
    const body = JSON.parse((await limitedBody(res, 1024 * 1024)).toString());
    if (!body.userStatus || body.error) throw new Fault(502, 'invalid_status', 'GetUserStatus 返回结构不符合预期');
    const meta = new codec.PB().str(1, 'devin-cli').str(2, VERSION).str(3, token).str(4, 'en').str(5, process.platform).str(7, VERSION).str(12, 'chisel').str(28, 'chisel');
    const modelsRes = await get(MODELS_RPC, { method: 'POST', headers: { 'Content-Type': 'application/proto', 'Connect-Protocol-Version': '1' }, body: new codec.PB().bytes(1, meta.done()).done() });
    const raw = await limitedBody(modelsRes, 4 * 1024 * 1024), families = codec.parseConfigFamilies(raw);
    if (!families.length) throw new Fault(502, 'empty_models', 'Devin 未返回账号可用模型；不使用静态模型列表冒充可用');
    const free = codec.parseFree(raw);
    const models = [...new Map([...codec.listed(families, [], {}, free), ...families.flatMap(f => f.models.map(m => ({ ...m, free: free.has(m.id) })))].map(m => [m.id, { id: m.id, name: m.name || m.id, free: Boolean(m.free) }])).values()];
    return { ...quotaSnapshot(body.userStatus), models, families, schema_version: 1, source: 'GetUserStatus+GetCliModelConfigs' };
  }
  async complete(account, token, protocol, body, signal) {
    const fixed = isSweBridge(this.config.sweRoute, account);
    if (isSweRoute(this.config.sweRoute, account.group_id, body.model) && !fixed)
      throw new Fault(503, 'fixed_swe_unavailable', 'SWE 请求不属于配置的固定上游');
    if (account.adapter === 'openai') {
      if (fixed ? protocol !== 'responses' || !isSweRoute(this.config.sweRoute, account.group_id, body.model) : protocol !== 'chat/completions')
        throw new Fault(400, 'unsupported_protocol', '此上游未配置该模型或协议');
      return this.call(account, account.base_url + '/' + protocol, { method: 'POST', redirect: 'error', signal,
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', ...(fixed ? { Accept: body.stream ? 'text/event-stream' : 'application/json' } : {}) }, body: JSON.stringify(body) });
    }
    const fn = { 'chat/completions': codec.complete, responses: codec.completeResponses, messages: codec.completeAnthropic }[protocol];
    return fn({ key: token, server: account.base_url, families: account.snapshot.families,
      fetch: (url, init = {}) => this.call(account, url, init) }, body, signal);
  }
}
