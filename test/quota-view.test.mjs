import test from 'node:test';
import assert from 'node:assert/strict';
import { quotaRows, quotaTotals, formatQuota, formatQuotaTime } from '../public/quota.js';

const now = Date.parse('2026-11-24T12:00:00Z');
const window = (name, remaining, reset_at = now + 60000) => ({ name, remaining, reset_at });
function account(windows, overrides = {}, plan = 'Max') {
  return { enabled: 1, status: 'ready', adapter: 'devin', checked_at: now - 60000, active: 0, concurrency: 1, schedulable: true,
    snapshot: { windows, plan }, ...overrides };
}

test('quota adds percentage points, counts explicit zero and does not mix weekly, daily, or ACU', () => {
  const data = Array.from({ length: 39 }, () => account([window('weekly', 100), window('daily', 25), window('acu', 100)]));
  data.push(account([window('weekly', 99), window('daily', 0)]), account([window('weekly', 0)]));
  const rows = quotaRows(data, now), weekly = quotaTotals(rows, 'weekly', now), daily = quotaTotals(rows, 'daily', now);
  assert.deepEqual(weekly, { remaining: 3999, known: 41, positive: 40, empty: 1, nextReset: now + 60000 });
  assert.deepEqual(daily, { remaining: 975, known: 40, positive: 39, empty: 1, nextReset: now + 60000 });
  assert.equal(formatQuota(weekly.remaining), '3,999%');
  assert.equal(formatQuotaTime(now + 60000), '11/24 20:01');
});

test('zero, missing, stale, past reset, disabled, expired, Free and bridge are distinct', () => {
  const full = [window('weekly', 100)];
  const rows = quotaRows([
    account([window('weekly', 0)]), account([window('weekly', null)]), account([window('weekly', 60, now)]),
    account(full, { enabled: 0 }), account(full, { status: 'auth_error' }), account(full, { stale: true }),
    account(full, { snapshot: { plan: 'Max', windows: full, expires_at: now } }), account(full, {}, 'Devin Free'), account(full, { adapter: 'openai' }),
    account(full, { checked_at: 0 }), account([window('weekly', '35')]), account([window('weekly', 101)]),
  ], now);
  assert.deepEqual(rows.slice(0, 10).map(r => r.state), ['额度窗口耗尽', '未提供额度', '重置后待刷新', '已暂停', '鉴权异常', '快照过期', '套餐到期', '免费套餐', '桥接无可核验额度', '待巡检']);
  assert.equal(rows[2].windows.weekly.value, 60);
  assert.equal(rows[2].windows.weekly.counted, false);
  assert.equal(quotaTotals(rows, 'weekly', now).remaining, 0);
  assert.equal(quotaTotals(rows.slice(1), 'weekly', now).remaining, null);
  assert.equal(formatQuota(null), '—');
});

test('pending resets, lowest time, and concurrency do not imply a balance or alter quota totals', () => {
  const rows = quotaRows([
    account([window('weekly', 35.55, now + 120000)], { active: 1 }),
    account([window('weekly', 12, now + 30000)], { cooldown_until: now + 6000 }),
    account([window('weekly', 45, now - 60000), window('daily', 10)], { schedulable: false }),
  ], now);
  assert.deepEqual(rows.map(r => r.state), ['并发已满', '冷却中', '暂不可调度']);
  assert.ok(rows.every(r => r.hasBalance));
  assert.equal(quotaTotals(rows, 'weekly', now).remaining, 47.55);
  assert.equal(quotaTotals(rows, 'weekly', now).nextReset, now + 30000);
  assert.equal(quotaTotals(rows, 'daily', now).remaining, 10);
});
