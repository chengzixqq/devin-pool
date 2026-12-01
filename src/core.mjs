import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync, mkdirSync } from 'node:fs';
import { resolve } from 'node:path';

export const hash = value => createHash('sha256').update(value).digest('hex');
export const secret = prefix => prefix + randomBytes(32).toString('base64url');
export const equal = (a, b) => timingSafeEqual(Buffer.from(hash(String(a))), Buffer.from(hash(String(b))));
export class Fault extends Error {
  constructor(status, code, message, retryAfter = 0) { super(message); Object.assign(this, { status, code, retryAfter }); }
}
export function assert(test, message, status = 400, code = 'invalid_request') {
  if (!test) throw new Fault(status, code, message);
}
export function text(value, field, max = 160) {
  assert(typeof value === 'string' && value.trim().length > 0 && value.length <= max, `${field} 必须为 1–${max} 字符`);
  return value.trim();
}
export function integer(value, fallback, min = 1, max = 10000) {
  const n = value ?? fallback;
  assert(Number.isInteger(n) && n >= min && n <= max, `数值范围为 ${min}–${max}`);
  return n;
}
export function seal(key, value, context) {
  const iv = randomBytes(12), cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(context));
  return Buffer.concat([iv, cipher.update(value), cipher.final(), cipher.getAuthTag()]).toString('base64');
}
export function unseal(key, value, context) {
  const b = Buffer.from(value, 'base64'), cipher = createDecipheriv('aes-256-gcm', key, b.subarray(0, 12));
  cipher.setAAD(Buffer.from(context)); cipher.setAuthTag(b.subarray(-16));
  return Buffer.concat([cipher.update(b.subarray(12, -16)), cipher.final()]).toString();
}
export function retrySeconds(value, now = Date.now()) {
  if (value == null || value === '') return 60;
  const raw = String(value).trim();
  if (/^\d+$/.test(raw)) {
    const n = Number(raw);
    return Number.isSafeInteger(n) && n <= Math.floor((Number.MAX_SAFE_INTEGER-now)/1000) ? Math.max(1, n) : 60;
  }
  // Only parse an HTTP date, not arbitrary numerals, floats, or error text.
  if (!/^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} [A-Za-z]{3} \d{4} \d{2}:\d{2}:\d{2} GMT$/.test(raw)) return 60;
  const t = Date.parse(raw);
  return Number.isFinite(t) ? Math.max(1, Math.ceil((t-now)/1000)) : 60;
}
// The optional SWE Responses route is an explicit binding, never a fallback pool.
// MODEL_ACCOUNT_RPM 形如 "gemini-4-carbon=1,gemini-4-carbon-high=1,gemini-4-neon=2".
// 返回 { exact: Map, prefixes: [base, rpm][] }，查找时先精确再按 "-" 逐级退化匹配。
export function parseModelAccountRpm(str) {
  const exact = new Map();
  for (const pair of String(str).split(',')) {
    const t = pair.trim(); if (!t) continue;
    const eq = t.lastIndexOf('='); if (eq < 1) continue;
    const model = t.slice(0, eq).trim().toLowerCase(), rpm = Number(t.slice(eq + 1).trim());
    if (model && Number.isFinite(rpm) && rpm >= 0) exact.set(model, Math.floor(rpm));
  }
  return exact;
}
export function modelRpmCap(map, model) {
  if (!map || !map.size) return null;
  let m = String(model || '').toLowerCase();
  for (;;) {
    if (map.has(m)) return map.get(m);
    const i = m.lastIndexOf('-'); if (i < 0) return null;
    m = m.slice(0, i);
  }
}
export function sweRouteSettings(env) {
  const groupId = env.SWE_RESPONSES_GROUP_ID, accountId = env.SWE_RESPONSES_ACCOUNT_ID;
  if (!groupId && !accountId) return null;
  assert(typeof groupId === 'string' && /^[\w-]{1,64}$/.test(groupId) &&
    typeof accountId === 'string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(accountId),
    'SWE 固定上游需要同时指定网关分组 ID 和专用 OpenAI 兼容账号 UUID', 500, 'invalid_swe_route');
  return { groupId, accountId: accountId.toLowerCase() };
}
export const isFixedSweModel = model => model === 'swe-2' || model === 'swe-2-flash';
export const isSweRoute = (route, groupId, model) => Boolean(route && route.groupId === groupId && isFixedSweModel(model));
export const isSweBridge = (route, a) => Boolean(route && a.id === route.accountId && a.group_id === route.groupId && a.adapter === 'openai');
export function settings(env = process.env) {
  const dataDir = resolve(env.DATA_DIR || 'data');
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  let local = {};
  try { local = JSON.parse(readFileSync(resolve(dataDir, 'secrets.json'), 'utf8')); } catch {}
  const adminToken = env.ADMIN_TOKEN || local.adminToken;
  const encryptionKey = env.ENCRYPTION_KEY || local.encryptionKey;
  assert(typeof adminToken === 'string' && adminToken.length >= 32 && !/\s/.test(adminToken) && /^[a-f0-9]{64}$/i.test(encryptionKey || ''), '先运行 node scripts/init.mjs，或设置 ADMIN_TOKEN / ENCRYPTION_KEY', 500);
  return {
    dataDir, adminToken, masterKey: Buffer.from(encryptionKey, 'hex'), host: env.HOST || '127.0.0.1',
    port: integer(Number(env.PORT || 8787), 8787, 0, 65535),
    timeoutMs: integer(Number(env.REQUEST_TIMEOUT_MS || 180000), 180000, 1000, 6 * 3600 * 1000),
    maxBody: 8 * 1024 * 1024, maxResponse: 32 * 1024 * 1024,
    quotaTtlMs: integer(Number(env.QUOTA_TTL_MS || 3600000), 3600000, 60000, 86400000), autoRefresh: env.AUTO_REFRESH === '1',
    upstreamOrigins: (env.UPSTREAM_ORIGINS || '').split(',').map(x => x.trim()).filter(Boolean), sweRoute: sweRouteSettings(env),
    // 每座位×模型限速：环境变量 MODEL_ACCOUNT_RPM="gemini-4-carbon=1,gemini-4-neon=2"
    // 值是该模型在单个账号上每分钟允许的最大新建请求数（含运行中）。
    modelAccountRpm: parseModelAccountRpm(env.MODEL_ACCOUNT_RPM || ''),
  };
}
export function baseURL(value, config) {
  let u; try { u = new URL(value); } catch { throw new Fault(400, 'invalid_url', '上游地址不是有效 URL'); }
  assert(!u.username && !u.password && !u.search && !u.hash && ['http:', 'https:'].includes(u.protocol), '上游 URL 禁止凭据、query、fragment');
  assert(config.upstreamOrigins.includes(u.origin), `请先在 UPSTREAM_ORIGINS 中显式配置该上游 origin: ${u.origin}`);
  return u.href.replace(/\/+$/, '');
}
