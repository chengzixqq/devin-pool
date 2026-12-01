// Read-only presentation model. Dashboard totals never feed the scheduler.
const windowNames = ['weekly', 'daily'];
const dayFormat = new Intl.DateTimeFormat('zh-CN', {
  timeZone: 'Asia/Shanghai', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
});
const percentFormat = new Intl.NumberFormat('zh-CN', { maximumFractionDigits: 2 });
const isTime = n => typeof n === 'number' && Number.isFinite(n) && n > 0 && n <= 8.64e15;

export const formatQuota = n => n === null ? '—' : `${percentFormat.format(n)}%`;
export const formatQuotaTime = ms => isTime(ms) ? dayFormat.format(ms) : '—';

export function quotaRows(accounts, now = Date.now()) {
  return accounts.map(account => {
    const snapshot = account.snapshot || {};
    const plan = snapshot.plan || '';
    let excluded = '';
    if (!account.enabled) excluded = '已暂停';
    else if (account.status === 'auth_error') excluded = '鉴权异常';
    else if (isTime(snapshot.expires_at) && snapshot.expires_at <= now) excluded = '套餐到期';
    else if (!isTime(account.checked_at) || account.status === 'pending') excluded = '待巡检';
    else if (account.stale) excluded = '快照过期';
    else if (account.adapter === 'openai' || plan === 'bridge') excluded = '桥接无可核验额度';
    else if (/^(?:devin\s+)?free$/i.test(plan.trim())) excluded = '免费套餐';

    const windows = {};
    for (const key of windowNames) {
      const w = Array.isArray(snapshot.windows) ? snapshot.windows.find(w => w?.name === key) : null;
      const known = typeof w?.remaining === 'number' && Number.isFinite(w.remaining) && w.remaining >= 0 && w.remaining <= 100;
      const reset = isTime(w?.reset_at) ? w.reset_at : null;
      const old = reset !== null && reset <= now ? '重置后待刷新' : '';
      windows[key] = { value: known ? w.remaining : null, reset, reason: known ? (excluded || old) : '未提供', counted: known && !excluded && !old };
    }

    const counted = windowNames.filter(k => windows[k].counted);
    const full = account.active >= account.concurrency && account.concurrency > 0;
    const state = excluded || (account.cooldown_until > now ? '冷却中'
      : counted.some(k => windows[k].value === 0) ? '额度窗口耗尽'
      : !counted.length ? (windowNames.some(k => windows[k].reason === '重置后待刷新') ? '重置后待刷新' : '未提供额度')
      : !account.schedulable ? '暂不可调度' : full ? '并发已满' : '就绪');
    return { account, plan, windows, state, hasBalance: counted.some(k => windows[k].value > 0) };
  });
}

export function quotaTotals(rows, key, now = Date.now()) {
  const known = rows.filter(r => r.windows[key].counted).map(r => r.windows[key]);
  const resets = known.map(w => w.reset).filter(ms => ms !== null && ms > now);
  return {
    remaining: known.length ? known.reduce((sum, w) => sum + w.value, 0) : null,
    known: known.length, positive: known.filter(w => w.value > 0).length,
    empty: known.filter(w => w.value === 0).length,
    nextReset: resets.length ? resets.reduce((earliest, ms) => Math.min(earliest, ms)) : null,
  };
}
