import { DatabaseSync } from 'node:sqlite';
import { chmodSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { hash, secret, seal, unseal, assert, text, integer, Fault, baseURL, isSweRoute, isSweBridge, modelRpmCap } from './core.mjs';
import { providerBackoff } from './backoff.mjs';

function upstreamToken(value, adapter) {
  const token = text(value, 'token', 8192);
  assert(!/\s/.test(token) && !/----.+----/.test(token) && !/^[^@]+@[^@]+----/.test(token), '请单独填写一枚上游访问令牌');
  if (adapter === 'devin') assert(/^cog_[A-Za-z0-9_-]{16,}$/.test(token), 'Devin 适配器需要 cog_ PAT');
  return token;
}

export class Store {
  constructor(path, config) {
    this.config = config;
    this.db = new DatabaseSync(path);
    if (path !== ':memory:') chmodSync(path, 0o600);
    this.db.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS groups(id TEXT PRIMARY KEY,name TEXT NOT NULL,concurrency INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS accounts(
        id TEXT PRIMARY KEY,name TEXT NOT NULL,group_id TEXT NOT NULL REFERENCES groups(id),adapter TEXT NOT NULL,
        base_url TEXT NOT NULL,secret TEXT NOT NULL,fingerprint TEXT UNIQUE NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,
        status TEXT NOT NULL DEFAULT 'pending',concurrency INTEGER NOT NULL,rpm INTEGER NOT NULL,
        cooldown_until INTEGER NOT NULL DEFAULT 0,failures INTEGER NOT NULL DEFAULT 0,last_used INTEGER NOT NULL DEFAULT 0,
        checked_at INTEGER NOT NULL DEFAULT 0,next_check INTEGER NOT NULL DEFAULT 0,snapshot TEXT NOT NULL DEFAULT '{}',
        last_error TEXT,created_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS api_keys(id TEXT PRIMARY KEY,name TEXT NOT NULL,group_id TEXT NOT NULL REFERENCES groups(id),
        digest TEXT UNIQUE NOT NULL,prefix TEXT NOT NULL,rpm INTEGER NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,created_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY,key_id TEXT NOT NULL,group_id TEXT NOT NULL,
        account_id TEXT,model TEXT NOT NULL,protocol TEXT NOT NULL,started_at INTEGER NOT NULL,finished_at INTEGER,
        status TEXT NOT NULL,http_status INTEGER,usage TEXT,idem TEXT,body_hash TEXT,UNIQUE(key_id,idem));
      CREATE TABLE IF NOT EXISTS affinity(key_id TEXT NOT NULL,session_hash TEXT NOT NULL,account_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL,PRIMARY KEY(key_id,session_hash));
      CREATE TABLE IF NOT EXISTS breakers(origin TEXT PRIMARY KEY,until_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,at INTEGER NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS requests_account_time ON requests(account_id,started_at);
      CREATE INDEX IF NOT EXISTS requests_key_time ON requests(key_id,started_at);
      CREATE INDEX IF NOT EXISTS requests_state ON requests(status,group_id);
      INSERT OR IGNORE INTO groups VALUES('default','默认池',4);`);
    // Fail closed if the encryption key changed; do not create an unusable new database silently.
    const check = this.get("SELECT v FROM meta WHERE k='key_check'");
    if (check) assert(unseal(config.masterKey, check.v, 'key-check') === 'devin-pool-v1', '加密主密钥不匹配', 500);
    else this.run("INSERT INTO meta VALUES('key_check',?)", seal(config.masterKey, 'devin-pool-v1', 'key-check'));
  }
  get(sql, ...args) { return this.db.prepare(sql).get(...args); }
  all(sql, ...args) { return this.db.prepare(sql).all(...args); }
  run(sql, ...args) { return this.db.prepare(sql).run(...args); }
  transaction(fn) {
    this.db.exec('BEGIN IMMEDIATE');
    try { const out = fn(); this.db.exec('COMMIT'); return out; } catch (e) { this.db.exec('ROLLBACK'); throw e; }
  }
  recover() { this.run("UPDATE requests SET status='unknown',finished_at=? WHERE status='running'", Date.now()); }
  audit(action, target, actor = 'admin') { this.run('INSERT INTO audit(at,actor,action,target) VALUES(?,?,?,?)', Date.now(), actor, action, target); }
  groups() { return this.all('SELECT * FROM groups ORDER BY id'); }
  createGroup(input) {
    const id = text(input.id, '分组 ID', 64); assert(/^[a-zA-Z0-9_-]+$/.test(id), '分组 ID 仅允许字母数字、下划线、连字符');
    assert(!this.get('SELECT id FROM groups WHERE id=?', id), '分组已存在', 409);
    this.run('INSERT INTO groups VALUES(?,?,?)', id, text(input.name, '分组名称'), integer(input.concurrency, 4, 1, 64));
    this.audit('group.create', id); return { id };
  }
  createKey(input) {
    const group = input.group_id || 'default'; assert(this.get('SELECT id FROM groups WHERE id=?', group), '分组不存在');
    const token = secret('dpg_'), id = randomUUID();
    this.run('INSERT INTO api_keys VALUES(?,?,?,?,?,?,1,?)', id, text(input.name, '密钥名称'), group, hash(token), token.slice(0, 12), integer(input.rpm, 60), Date.now());
    this.audit('key.create', id); return { id, token, group_id: group };
  }
  keys() { return this.all('SELECT id,name,group_id,prefix,rpm,enabled,created_at FROM api_keys ORDER BY created_at DESC'); }
  authenticate(token) { return this.get('SELECT * FROM api_keys WHERE digest=? AND enabled=1', hash(token)); }
  revokeKey(id) { assert(this.run('UPDATE api_keys SET enabled=0 WHERE id=?', id).changes, '密钥不存在', 404); this.audit('key.revoke', id); }
  addAccount(input) {
    assert(!Object.hasOwn(input, 'password'), '请提供已获授权的上游令牌');
    const group = input.group_id || 'default'; assert(this.get('SELECT id FROM groups WHERE id=?', group), '分组不存在');
    const adapter = input.adapter || 'devin'; assert(['devin', 'openai'].includes(adapter), 'adapter 应为 devin 或 openai');
    const token = upstreamToken(input.token, adapter);
    const fingerprint = hash(token); const exists = this.get('SELECT id FROM accounts WHERE fingerprint=?', fingerprint);
    if (exists) return { id: exists.id, duplicate: true };
    const id = randomUUID(), url = adapter === 'devin' ? 'https://server.codeium.com' : baseURL(input.base_url, this.config);
    this.run(`INSERT INTO accounts(id,name,group_id,adapter,base_url,secret,fingerprint,concurrency,rpm,created_at)
      VALUES(?,?,?,?,?,?,?,?,?,?)`, id, text(input.name, '账号名称'), group, adapter, url, seal(this.config.masterKey, token, id), fingerprint, integer(input.concurrency, 1, 1, 16), integer(input.rpm, 10, 1, 600), Date.now());
    this.audit('account.import', id); return { id, duplicate: false };
  }
  importAccounts(input) {
    assert(Array.isArray(input.accounts) && input.accounts.length > 0 && input.accounts.length <= 1000, 'accounts 数量须为 1–1000');
    return this.transaction(() => input.accounts.map(x => this.addAccount({ ...x, group_id: input.group_id || x.group_id })));
  }
  account(id) { const row = this.get('SELECT * FROM accounts WHERE id=?', id); return row && { ...row, snapshot: JSON.parse(row.snapshot) }; }
  credential(row) { return unseal(this.config.masterKey, row.secret, row.id); }
  accounts() {
    return this.all('SELECT * FROM accounts ORDER BY created_at DESC').map(({ secret, fingerprint, ...a }) => {
      const out = { ...a, snapshot: JSON.parse(a.snapshot), active: this.get("SELECT count(*) n FROM requests WHERE account_id=? AND status='running'", a.id).n };
      out.schedulable = (out.snapshot.models || []).some(m => this.readyFor(out, m.id));
      out.stale = Date.now() - out.checked_at > this.config.quotaTtlMs;
      return out;
    });
  }
  patchAccount(id, patch) {
    assert(!Object.hasOwn(patch, 'password'), '请提供已获授权的上游令牌');
    const a = this.account(id); assert(a, '账号不存在', 404);
    if (patch.enabled !== undefined) assert(typeof patch.enabled === 'boolean', 'enabled 必须为布尔值');
    if (patch.name !== undefined) text(patch.name, '账号名称');
    const concurrency = integer(patch.concurrency, a.concurrency, 1, 16), rpm = integer(patch.rpm, a.rpm, 1, 600);
    if (patch.token !== undefined) {
      const token = upstreamToken(patch.token, a.adapter);
      assert(!this.get("SELECT id FROM requests WHERE account_id=? AND status='running'", id), '账号有运行中请求，不能更换凭据', 409);
      const existing = this.get('SELECT id FROM accounts WHERE fingerprint=?', hash(token));
      assert(!existing || existing.id === id, '凭据已属于另一个账号', 409);
      this.transaction(() => {
        this.run("UPDATE accounts SET secret=?,fingerprint=?,snapshot='{}',checked_at=0,next_check=0,status='pending',failures=0,last_error=NULL WHERE id=?", seal(this.config.masterKey, token, id), hash(token), id);
        this.run('DELETE FROM affinity WHERE account_id=?', id);
        this.audit('account.token.rotate', id);
      });
    }
    this.run('UPDATE accounts SET enabled=?,name=?,concurrency=?,rpm=? WHERE id=?', patch.enabled === undefined ? a.enabled : +patch.enabled, patch.name ?? a.name, concurrency, rpm, id);
    this.audit('account.update', id); return { id };
  }
  saveSnapshot(id, snapshot) {
    const now = Date.now();
    this.run("UPDATE accounts SET snapshot=?,checked_at=?,next_check=?,status='ready',last_error=NULL,failures=0 WHERE id=?", JSON.stringify(snapshot), now, now + 300000, id);
    this.audit('account.probe.ok', id, 'system');
  }
  markFailure(id, status, retryAfter = 60) {
    const now = Date.now(), a = this.account(id); if (!a) return;
    let state = a.status, cooldown = a.cooldown_until, origin = new URL(a.base_url).origin;
    if ([401, 403].includes(status)) state = 'auth_error';
    else if (status === 429) {
      state = 'cooldown'; cooldown = Math.max(cooldown, now + retryAfter * 1000);
      // Back off the upstream origin too: a shared-IP 429 must not become a cross-account retry storm.
      // Devin 每个 seat 限流独立（argon 同 seat 能过、carbon 429 可证），无 origin 级共享配额。
      // origin-wide 熔断会让任一 seat 的 carbon 429 锁死全池 argon/flash，形成永不解除的放大器，故不写。
    } else if (status >= 500) { state = 'cooldown'; cooldown = Math.max(cooldown, now + Math.min(900, 15 * 2 ** Math.min(a.failures, 6)) * 1000); }
    this.run('UPDATE accounts SET status=?,cooldown_until=?,failures=failures+1,last_error=?,next_check=? WHERE id=?', state, cooldown, `upstream_${status}`, Math.max(cooldown, now + 60000), id);
    this.audit('account.error.' + status, id, 'system');
  }
  hasCurrentCapability(a, model, now) {
    if (!a.enabled || !['ready', 'cooldown'].includes(a.status) || now - a.checked_at > this.config.quotaTtlMs) return false;
    const capability = a.snapshot.models?.find(x => x.id === model);
    if (!capability) return false;
    // A Free plan can expose the full catalog and reset quota percentages even
    // though premium inference is rejected. Advertise only its explicit free tier.
    if (/^(?:devin\s+)?free$/i.test(a.snapshot.plan || '') && !capability.free) return false;
    if (a.snapshot.expires_at && a.snapshot.expires_at <= now) return false;
    // Daily/weekly subscription quota percentages are a best-effort signal: a
    // snapshot that reads 0 can be a transient probe artifact even while the
    // upstream still accepts work. Treat it as advisory — the real throttle
    // comes back as upstream_429 and is handled by cooldown/breaker logic.
    // A non-daily/non-weekly window reading 0 (e.g. ACU hard cap) is still
    // treated as authoritative for non-free models.
    if (a.snapshot.windows?.some(w => w.remaining <= 0 && !['daily', 'weekly'].includes(w.name) && !capability.free)) return false;
    return true;
  }
  originCooldown(a) {
    return this.get('SELECT until_at FROM breakers WHERE origin=?', new URL(a.base_url).origin)?.until_at || 0;
  }
  readyFor(a, model, now = Date.now()) {
    return this.hasCurrentCapability(a, model, now) && a.cooldown_until <= now && this.originCooldown(a) <= now;
  }
  models(key) {
    const map = new Map(), route = this.config.sweRoute;
    for (const a of this.accounts().filter(a => a.group_id === key.group_id))
      for (const m of a.snapshot.models || []) {
        const fixed = isSweRoute(route, key.group_id, m.id);
        if (fixed !== isSweBridge(route, a)) continue;
        if (this.readyFor(a, m.id)) map.set(m.id, { id: m.id, object: 'model', owned_by: 'devin-pool', created: 0 });
      }
    return [...map.values()];
  }
  acquire(key, request, now = Date.now()) {
    const route = this.config.sweRoute, fixed = isSweRoute(route, key.group_id, request.model);
    if (fixed && request.protocol !== 'responses') throw new Fault(400, 'unsupported_protocol', '此分组的 SWE-2 仅支持 /v1/responses');
    return this.transaction(() => {
      if (request.idempotency) {
        const prev = this.get('SELECT status,body_hash FROM requests WHERE key_id=? AND idem=?', key.id, hash(request.idempotency));
        if (prev) throw new Fault(409, prev.body_hash === request.bodyHash ? 'duplicate_request' : 'idempotency_conflict', `该 Idempotency-Key 已使用（${prev.status}），未重复调用上游`);
      }
      const keyCount = this.get('SELECT count(*) n FROM requests WHERE key_id=? AND started_at>?', key.id, now - 60000).n;
      assert(keyCount < key.rpm, '客户端 RPM 已达上限', 429, 'client_rate_limit');
      const group = this.get('SELECT * FROM groups WHERE id=?', key.group_id);
      assert(this.get("SELECT count(*) n FROM requests WHERE group_id=? AND status='running'", key.group_id).n < group.concurrency, '分组并发已满', 429, 'pool_busy');
      this.run('DELETE FROM affinity WHERE expires_at<?', now);
      const sessionHash = hash(request.session), bound = this.get('SELECT account_id FROM affinity WHERE key_id=? AND session_hash=?', key.id, sessionHash);
      // Signed reasoning state (encrypted_content etc.) is self-contained: the
      // upstream validates it regardless of which seat continues the turn. Many
      // gateway clients (relays, one-shot tools) never echo X-Pool-Session, so a
      // hard rejection here breaks every multi-turn conversation behind them.
      // Stickiness is still honored when a binding exists.
      let candidates = this.accounts().filter(a => a.group_id === key.group_id && (!bound || a.id === bound.account_id));
      candidates = candidates.filter(a => fixed ? isSweBridge(route, a) : !isSweBridge(route, a) && (a.adapter === 'devin' || request.protocol === 'chat/completions'));
      candidates = candidates.filter(a => this.hasCurrentCapability(a, request.model, now) && a.active < a.concurrency && this.get('SELECT count(*) n FROM requests WHERE account_id=? AND started_at>?', a.id, now - 60000).n < a.rpm);
      // 每座位×模型限速：超上流速率限制（如 gemini-4-carbon）会立刻 429 并把该座位
      // 打入冷却，浪费容量。这里按环境配置的 model=rpm 提前把已打满的座位剔出候选，
      // 让请求落到还有余量的座位，或在全部打满时明确 pool_unavailable 而非伪 200。
      const modelCap = modelRpmCap(this.config.modelAccountRpm, request.model);
      if (modelCap != null)
        candidates = candidates.filter(a => this.get('SELECT count(*) n FROM requests WHERE account_id=? AND model=? AND started_at>?', a.id, request.model, now - 60000).n < modelCap);
      // Explain a proven origin-wide 429 without relaxing it or consulting another
      // group/session. Disabled, stale, quota-empty, or independently cooling seats
      // aren't evidence of provider throttling. Never open a lease on rejection.
      let retryAt = Infinity;
      candidates = candidates.filter(a => {
        const until = this.originCooldown(a);
        if (until > now && (a.cooldown_until <= now || a.last_error === 'upstream_429'))
          retryAt = Math.min(retryAt, Math.max(until, a.cooldown_until));
        return until <= now && a.cooldown_until <= now;
      });
      if (!candidates.length && request.protocol === 'gemini' && Number.isFinite(retryAt))
        throw providerBackoff(Math.ceil((retryAt-now)/1000));
      candidates.sort((a, b) => a.active - b.active || a.last_used - b.last_used);
      if (fixed && !bound && !candidates.length) throw new Fault(503, 'fixed_swe_unavailable', 'SWE 专用上游暂不可用；未改用其他账号');
      assert(candidates.length, bound ? '会话绑定账号暂不可用；保留粘连，不跨账号重放' : '没有可用账号：检查模型、额度、巡检时效、并发或冷却状态', 503, bound ? 'sticky_unavailable' : 'pool_unavailable');
      const a = candidates[0], id = randomUUID();
      this.run("INSERT INTO requests(id,key_id,group_id,account_id,model,protocol,started_at,status,idem,body_hash) VALUES(?,?,?,?,?,?,?,'running',?,?)", id, key.id, key.group_id, a.id, request.model, request.protocol, now, request.idempotency ? hash(request.idempotency) : null, request.bodyHash);
      this.run('INSERT INTO affinity VALUES(?,?,?,?) ON CONFLICT(key_id,session_hash) DO UPDATE SET expires_at=excluded.expires_at', key.id, sessionHash, a.id, now + 7 * 86400000);
      this.run('UPDATE accounts SET last_used=? WHERE id=?', now, a.id);
      return { id, account: this.account(a.id) };
    });
  }
  finish(id, status, httpStatus, usage = null) {
    this.run("UPDATE requests SET status=?,http_status=?,usage=?,finished_at=? WHERE id=? AND status='running'", status, httpStatus, usage ? JSON.stringify(usage) : null, Date.now(), id);
  }
  // Route future continuations carrying this sealed state back to the account
  // whose key encrypted it. Sealed states are single-use upstream, so a
  // conflicting existing binding (a retried first turn resealed elsewhere) is
  // left untouched rather than stealing the conversation mid-flight.
  bindSealed(keyId, sealed, accountId, now = Date.now()) {
    this.run('INSERT INTO affinity VALUES(?,?,?,?) ON CONFLICT(key_id,session_hash) DO NOTHING', keyId, hash('sealed:' + hash(sealed)), accountId, now + 7 * 86400000);
  }
  recent() { return this.all('SELECT id,account_id,group_id,model,protocol,started_at,finished_at,status,http_status,usage FROM requests ORDER BY started_at DESC LIMIT 100'); }
  overview() {
    const rows = this.accounts();
    return { accounts: rows.length, ready: rows.filter(a => (a.snapshot.models || []).some(m => this.readyFor(a, m.id))).length,
      active: rows.reduce((n, a) => n + a.active, 0), requests: this.get('SELECT count(*) n FROM requests').n,
      groups: this.groups(), breakers: this.all('SELECT * FROM breakers WHERE until_at>?', Date.now()) };
  }
  close() { this.db.close(); }
}
