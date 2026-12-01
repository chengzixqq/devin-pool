import { Fault } from './core.mjs';

export class Prober {
  constructor(store, adapter) { this.store = store; this.adapter = adapter; this.busy = false; this.lastAt = 0; }
  async run(id) {
    const a = this.store.account(id), now = Date.now();
    if (!a) throw new Fault(404, 'not_found', '账号不存在');
    if (this.busy || now - this.lastAt < 2000) throw new Fault(429, 'probe_busy', '巡检串行执行，最小间隔 2 秒', 2);
    const breaker = this.store.get('SELECT until_at FROM breakers WHERE origin=?', new URL(a.base_url).origin);
    // Automatic scans use next_check (5 minutes); an explicit manual refresh may
    // recheck a successful snapshot after 30 seconds, never a failed cooldown.
    const until = Math.max(a.last_error ? a.next_check : a.checked_at + 30000, a.cooldown_until, breaker?.until_at || 0);
    if (until > now) throw new Fault(429, 'probe_cooldown', '该账号或上游仍处于巡检冷却期', Math.ceil((until - now) / 1000));
    this.busy = true; this.lastAt = now;
    try {
      const snapshot = await this.adapter.probe(a, this.store.credential(a), AbortSignal.timeout(30000));
      this.store.saveSnapshot(id, snapshot); return { id, snapshot };
    } catch (e) {
      const status = e.status || 502;
      this.store.markFailure(id, status, e.retryAfter || 60);
      // Credentials / upstream raw payloads never enter management logs or responses.
      throw new Fault(502, 'probe_failed', `巡检失败：upstream_${status}，已记录状态`, e.retryAfter || 0);
    } finally { this.busy = false; }
  }
  start() {
    this.timer = setInterval(async () => {
      if (this.busy) return;
      const now = Date.now();
      const a = this.store.accounts().filter(a => a.enabled && a.status !== 'auth_error' && a.next_check <= now && a.cooldown_until <= now)
        .sort((a, b) => a.checked_at - b.checked_at)[0];
      if (a) try { await this.run(a.id); } catch {}
    }, 5000);
    this.timer.unref();
  }
  stop() { clearInterval(this.timer); }
}
