/* No credentials in localStorage/sessionStorage. All user strings are escaped before HTML rendering. */
import { quotaRows, quotaTotals, formatQuota, formatQuotaTime } from './quota.js';

let adminToken = '', accounts = [], groups = [], keys = [], currentTab = 'quota', quotaUpdated = null, refreshPending;
const selected = new Set(), $ = id => document.getElementById(id);
const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' }[c]));
const stamp = ms => ms ? new Date(ms).toLocaleString('zh-CN', { hour12: false }) : '尚未检查';
function toast(message) { $('toast').textContent = message; $('toast').hidden = false; clearTimeout(toast.timer); toast.timer = setTimeout(() => $('toast').hidden = true, 6000); }
async function api(path, method = 'GET', body) {
  const r = await fetch('api/admin/' + path, { method, headers: { Authorization: 'Bearer ' + adminToken, ...(body ? { 'Content-Type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const data = await r.json(); if (!r.ok) throw new Error(data.error?.message || `HTTP ${r.status}`); return data;
}
const names = { quota: ['号池余量', '查看已核验的周、日额度和各账号的重置时间。'], accounts: ['账号资源', '在一个地方，管理凭据、额度与运行状态。'], keys: ['接入密钥', '让每个团队使用自己的资源池，凭据边界清晰可控。'], requests: ['请求记录', '每一次调度，都有可以追溯的结果。'], integration: ['Sub2API 接入', '一个兼容上游，连接你已有的工具。'] };
function changeTab(tab) {
  currentTab = tab;
  document.querySelectorAll('.tab-panel').forEach(el => el.hidden = el.id !== 'panel-' + tab);
  document.querySelectorAll('.nav').forEach(el => {
    const active = el.dataset.tab === tab;
    el.classList.toggle('active', active);
    if (active) el.setAttribute('aria-current', 'page'); else el.removeAttribute('aria-current');
  });
  $('account-stats').hidden = tab !== 'accounts';
  $('page-heading').textContent = $('crumb').textContent = names[tab][0];
  $('page-description').textContent = names[tab][1];
  if (!adminToken || $('workspace').hidden) return;
  if (tab === 'quota') renderQuota();
  if (tab === 'requests') loadRequests().catch(e => toast(e.message));
}
function visible() { const q = $('search').value.toLowerCase(), g = $('group-filter').value; return accounts.filter(a => (!q || (a.name + a.id).toLowerCase().includes(q)) && (!g || a.group_id === g)); }
function status(a) {
  if (!a.enabled) return ['暂停', 'neutral'];
  if (a.status === 'auth_error') return ['鉴权异常', 'danger'];
  if (a.cooldown_until > Date.now()) return ['冷却中', 'warn'];
  if (a.snapshot.windows?.some(w => w.remaining <= 0)) return [a.schedulable ? '仅免费模型' : '额度耗尽', 'warn'];
  if (a.snapshot.expires_at && a.snapshot.expires_at <= Date.now()) return ['套餐到期', 'warn'];
  if (a.status === 'pending') return ['待巡检', 'neutral'];
  if (a.stale) return ['待刷新', 'warn'];
  if (!a.schedulable) return ['上游不可用', 'warn'];
  return ['就绪', ''];
}
function renderAccounts() {
  const rows = visible(); $('account-count').textContent = accounts.length; $('account-empty').hidden = rows.length > 0;
  $('account-rows').innerHTML = rows.map(a => { const [state, cls] = status(a), windows = a.snapshot.windows || [];
    return `<tr><td><input type="checkbox" data-select="${a.id}" aria-label="选择 ${esc(a.name)}" ${selected.has(a.id) ? 'checked' : ''}></td><td>${esc(a.name)}<small>${a.id.slice(0, 8)} · ${esc(a.snapshot.plan || a.adapter)}</small></td><td>${esc(a.group_id)}</td><td><span class="badge ${cls}">${state}</span>${a.last_error ? `<small>${esc(a.last_error)}</small>` : ''}</td><td>${windows.length ? windows.map(w => `${esc(w.name)} ${Number(w.remaining).toFixed(1)}%`).join('<br>') : '—'}</td><td>${a.snapshot.models?.length || 0} 模型<small>${a.active} / ${a.concurrency} 并发 · ${a.rpm} RPM</small></td><td>${esc(a.checked_at ? stamp(a.checked_at) : '尚未检查')}</td><td><button data-probe="${a.id}">巡检</button><button data-toggle="${a.id}">${a.enabled ? '暂停' : '启用'}</button></td></tr>`;
  }).join(''); $('selected-count').textContent = selected.size + ' 个选中';
}
function quotaCell(w, label) {
  if (w.value === null) return '<span class="quota-missing">— 未提供</span>';
  const text = formatQuota(w.value), level = !w.counted || w.value === 0 ? 'empty-meter' : w.value <= 20 ? 'low-meter' : 'healthy-meter';
  const detail = [w.reason, w.reset ? '重置 ' + formatQuotaTime(w.reset) : ''].filter(Boolean).join(' · ');
  return `<div class="quota-value ${w.counted ? '' : 'quota-missing'}"><span>${text}</span><progress class="${level}" max="100" value="${w.value}" aria-label="${label}剩余 ${text}">${text}</progress></div>${detail ? `<small>${esc(detail)}</small>` : ''}`;
}
function renderQuota() {
  const now = Date.now(), group = $('quota-group').value;
  const rows = quotaRows(accounts.filter(a => !group || a.group_id === group), now);
  const weekly = quotaTotals(rows, 'weekly', now), daily = quotaTotals(rows, 'daily', now);
  for (const [key, summary] of [['weekly', weekly], ['daily', daily]]) {
    $('quota-' + key + '-total').textContent = formatQuota(summary.remaining);
    $('quota-' + key + '-detail').textContent = summary.known
      ? `${summary.positive} 个有余量 · ${summary.empty} 个为零 · ${summary.known}/${rows.length} 个计入`
      : '此分组没有可计入的额度快照';
  }
  const resets = [[weekly.nextReset, '周额度'], [daily.nextReset, '日额度']].filter(([ms]) => ms !== null).sort(([a], [b]) => a - b);
  $('quota-next-reset').textContent = formatQuotaTime(resets[0]?.[0]);
  $('quota-reset-detail').textContent = resets.length ? `北京时间 · ${resets.filter(([ms]) => ms === resets[0][0]).map(([, label]) => label).join(' / ')}` : '北京时间 · 暂无已知重置时间';
  $('quota-updated').textContent = '快照读取于 ' + formatQuotaTime(quotaUpdated);
  const visible = rows.filter(r => !$('quota-positive-only').checked || r.hasBalance);
  const rank = r => r.windows.weekly.counted ? r.windows.weekly.value : -1;
  const groupNames = new Map(groups.map(g => [g.id, g.name]));
  visible.sort((a, b) => rank(b) - rank(a) || Number(b.hasBalance) - Number(a.hasBalance) || a.account.name.localeCompare(b.account.name, 'zh-CN'));
  $('quota-row-count').textContent = `${visible.length} / ${rows.length}`;
  $('quota-empty').hidden = visible.length > 0;
  $('quota-rows').innerHTML = visible.map(({ account: a, state, windows, plan }) => {
    const tone = state === '就绪' ? '' : state === '鉴权异常' ? 'danger' : ['已暂停', '待巡检', '免费套餐', '桥接无可核验额度', '未提供额度'].includes(state) ? 'neutral' : 'warn';
    return `<tr><td class="quota-account">${esc(a.name)}<small>${esc(groupNames.get(a.group_id) || a.group_id)} · ${esc(plan || a.adapter)}</small></td><td><span class="badge ${tone}">${state}</span><small>${esc(a.active)} / ${esc(a.concurrency)} 并发</small></td><td>${quotaCell(windows.weekly, '周额度')}</td><td>${quotaCell(windows.daily, '日额度')}</td><td class="quota-time">${formatQuotaTime(a.checked_at)}</td></tr>`;
  }).join('');
}
function renderKeys() {
  $('key-empty').hidden = keys.length > 0;
  $('key-rows').innerHTML = keys.map(k => `<tr><td>${esc(k.name)}</td><td><code>${esc(k.prefix)}…</code></td><td>${esc(k.group_id)}</td><td>${k.rpm}</td><td><span class="badge ${k.enabled ? '' : 'neutral'}">${k.enabled ? '有效' : '已撤销'}</span></td><td>${k.enabled ? `<button data-revoke="${k.id}">撤销</button>` : '—'}</td></tr>`).join('');
}
function refresh() {
  if (!refreshPending) refreshPending = refreshSnapshot().finally(() => { refreshPending = null; });
  return refreshPending;
}
async function refreshSnapshot() {
  const [o, a, k] = await Promise.all([api('overview'), api('accounts'), api('keys')]); accounts = a; keys = k; groups = o.groups;
  quotaUpdated = Date.now();
  for (const n of ['accounts', 'ready', 'active', 'requests']) $('stat-' + n).textContent = o[n];
  const options = groups.map(g => `<option value="${esc(g.id)}">${esc(g.name)} · ${esc(g.id)}</option>`).join('');
  for (const el of document.querySelectorAll('.group-select')) { const old = el.value; el.innerHTML = options; if (groups.some(g => g.id === old)) el.value = old; }
  for (const id of ['group-filter', 'quota-group']) {
    const el = $(id), old = el.value;
    el.innerHTML = '<option value="">全部分组</option>' + options; el.value = groups.some(g => g.id === old) ? old : '';
  }
  $('breaker').hidden = o.breakers.length === 0; $('breaker').textContent = o.breakers.map(b => `上游 ${b.origin} 冷却至 ${stamp(b.until_at)}，不通过其他账号绕过本轮限流。`).join(' ');
  $('connection').textContent = '● 已连接 · ' + new Date().toLocaleTimeString('zh-CN', { hour12:false }); renderQuota(); renderAccounts(); renderKeys();
}
async function loadRequests() { const rows = await api('requests'); $('request-rows').innerHTML = rows.map(r => { let u; try { u = JSON.parse(r.usage || 'null'); } catch {} return `<tr><td><code title="${r.id}">${r.id.slice(0, 12)}</code><small>${esc(stamp(r.started_at))}</small></td><td>${esc(r.group_id)}<small>${esc(r.account_id?.slice(0, 8))}</small></td><td>${esc(r.model)}<small>${esc(r.protocol)}</small></td><td><span class="badge ${r.status === 'succeeded' ? '' : r.status === 'running' ? 'neutral' : 'warn'}">${esc(r.status)}</span><small>HTTP ${r.http_status || '—'}</small></td><td>${r.finished_at ? ((r.finished_at - r.started_at) / 1000).toFixed(2) + 's' : '运行中'}</td><td>${u ? esc(u.total_tokens ?? ((u.input_tokens || 0) + (u.output_tokens || 0))) : '—'}</td></tr>`; }).join(''); }
async function run(button, fn) { button.disabled = true; try { await fn(); } catch (e) { toast(e.message); } finally { button.disabled = false; } }
$('login-form').addEventListener('submit', e => { e.preventDefault(); run(e.submitter, async () => { adminToken = $('admin-token').value.trim(); try { await refresh(); } catch (e) { adminToken = ''; throw e; } $('admin-token').value = ''; $('login').hidden = true; $('workspace').hidden = false; changeTab(currentTab); }); });
$('logout').onclick = () => location.reload();
document.querySelectorAll('.nav').forEach(b => b.onclick = () => changeTab(b.dataset.tab));
$('refresh').onclick = e => run(e.target, refresh); $('requests-refresh').onclick = e => run(e.target, loadRequests);
$('quota-refresh').onclick = e => run(e.currentTarget, refresh);
$('quota-group').onchange = $('quota-positive-only').onchange = renderQuota;
$('search').oninput = renderAccounts; $('group-filter').onchange = renderAccounts;
$('select-all').onchange = e => { for (const a of visible()) if (e.target.checked) selected.add(a.id); else selected.delete(a.id); renderAccounts(); };
$('account-rows').onchange = e => { const id = e.target.dataset.select; if (!id) return; if (e.target.checked) selected.add(id); else selected.delete(id); $('selected-count').textContent = selected.size + ' 个选中'; };
$('account-rows').onclick = e => { const b = e.target.closest('button'); if (!b) return; run(b, async () => { if (b.dataset.probe) { await api(`accounts/${b.dataset.probe}/probe`, 'POST'); toast('巡检完成'); } if (b.dataset.toggle) { const a = accounts.find(a => a.id === b.dataset.toggle); await api('accounts/' + a.id, 'PATCH', { enabled: !a.enabled }); } await refresh(); }); };
$('probe-selected').onclick = e => run(e.target, async () => { if (!selected.size) return toast('请先选择账号'); let ok = 0, failed = 0; for (const id of [...selected]) { try { await api(`accounts/${id}/probe`, 'POST'); ok++; } catch { failed++; } await refresh(); if (ok + failed < selected.size) await new Promise(r => setTimeout(r, 2100)); } toast(`巡检完成：成功 ${ok}，失败或冷却 ${failed}`); });
for (const name of ['import', 'key', 'group']) $(name + '-open').onclick = () => $(name + '-dialog').showModal();
document.querySelectorAll('[data-close]').forEach(b => b.onclick = () => b.closest('dialog').close());
$('token-dialog').addEventListener('close', () => $('new-token').value = '');
$('adapter').onchange = () => $('upstream-label').hidden = $('adapter').value !== 'openai';
$('import-dialog').addEventListener('close', () => { $('import-token').value = ''; });
$('import-form').onsubmit = event => {
  event.preventDefault();
  run(event.submitter, async () => {
    const adapter = $('adapter').value;
    const account = { name: $('import-name').value.trim(), token: $('import-token').value.trim(), adapter };
    if (adapter === 'openai') account.base_url = $('upstream-url').value.trim();
    const result = await api('accounts/import', 'POST', { group_id: $('import-group').value, accounts: [account] });
    $('import-name').value = '';
    $('import-dialog').close();
    toast(result.items[0].duplicate ? '此令牌已导入' : '上游令牌已加密保存');
    await refresh();
  });
};
$('key-form').onsubmit = e => { e.preventDefault(); run(e.submitter, async () => { const r = await api('keys', 'POST', { name: $('key-name').value, group_id: $('key-group').value, rpm: Number($('key-rpm').value) }); $('key-dialog').close(); $('new-token').value = r.token; $('token-dialog').showModal(); await refresh(); }); };
$('group-form').onsubmit = e => { e.preventDefault(); run(e.submitter, async () => { await api('groups', 'POST', { id: $('group-id').value, name: $('group-name').value, concurrency: Number($('group-concurrency').value) }); $('group-dialog').close(); await refresh(); toast('分组已创建'); }); };
$('key-rows').onclick = e => { const b = e.target.closest('[data-revoke]'); if (b && confirm('撤销后，下游将立即无法使用此密钥。继续？')) run(b, async () => { await api('keys/' + b.dataset.revoke, 'DELETE'); await refresh(); }); };
$('copy-key').onclick = () => navigator.clipboard.writeText($('new-token').value).then(() => toast('已复制')).catch(() => toast('请手动选中复制'));
$('base-url').textContent = location.origin + '/v1';
setInterval(() => { if (adminToken && !$('workspace').hidden && !document.hidden) refresh().catch(() => $('connection').textContent = '连接中断'); }, 15000);
