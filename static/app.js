const state = {
  rows: [],
  page: 1,
  pageSize: 20,
  pages: 1,
  total: 0,
  logItems: [],
  lastLogSeq: 0,
  logStream: null,
  followLatestLogs: true,
  taskStatus: 'idle',
  running: false,
  workers: 0,
  refreshTimer: null,
  proxyOptions: { groups: [], default_group: '', config_path: '' },
  activeTab: 'accountsTab',
}

const PREFS_KEY = 'codex-relink-prefs'

function loadPrefs() {
  try {
    return JSON.parse(window.localStorage.getItem(PREFS_KEY) || '{}')
  } catch (_) {
    return {}
  }
}

function savePrefs(patch = {}) {
  const current = loadPrefs()
  window.localStorage.setItem(PREFS_KEY, JSON.stringify({ ...current, ...patch }))
}

async function api(url, options = {}) {
  const response = await fetch(url, options)
  if (url.includes('export-sub2') && response.ok) return response
  const data = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(data.detail || 'request_failed')
  return data
}

function renderSummary(summary = {}) {
  const root = document.getElementById('summary')
  root.innerHTML = [['总数', summary.total], ['成功', summary.ok], ['待处理', summary.pending], ['bad', summary.bad], ['运行中', state.running ? `${state.taskStatus}/${state.workers || 0}` : state.taskStatus]].map(([label, value]) => `
    <div class="card"><div class="label">${label}</div><div class="value">${value ?? 0}</div></div>
  `).join('')
}

function renderTaskState(task = {}) {
  state.taskStatus = task.status || 'idle'
  state.running = Boolean(task.running)
  state.workers = Number(task.workers || 0)
  const stopBtn = document.getElementById('stopBtn')
  const renewBtn = document.getElementById('renewBtn')
  const clearAccountsBtn = document.getElementById('clearAccountsBtn')
  const workersInput = document.getElementById('workersInput')
  if (stopBtn) {
    if (state.taskStatus === 'stopping') stopBtn.textContent = '结束中'
    else stopBtn.textContent = '结束'
    stopBtn.disabled = state.taskStatus === 'idle' || state.taskStatus === 'completed' || state.taskStatus === 'error' || state.taskStatus === 'stopped' || state.taskStatus === 'stopping'
  }
  renewBtn.disabled = state.running
  clearAccountsBtn.disabled = state.running || state.taskStatus === 'stopping'
  workersInput.disabled = state.running
  document.querySelectorAll('input[name="proxyNode"]').forEach((input) => {
    input.disabled = state.running
    input.closest('.proxy-node-radio')?.classList.toggle('disabled', state.running)
  })
  document.querySelectorAll('input[name="proxyGroup"]').forEach((input) => {
    input.disabled = state.running
  })
}

function currentProxyGroup() {
  return document.querySelector('input[name="proxyGroup"]:checked')?.value || ''
}

function selectedProxyNodes() {
  return Array.from(document.querySelectorAll('input[name="proxyNode"]:checked')).map((input) => input.value)
}

function renderSelectedProxyInfo() {
  const nodes = selectedProxyNodes()
  document.getElementById('selectedProxyInfo').textContent = nodes.length ? `已选: ${nodes.join(', ')}` : '已选: 无'
  const group = currentProxyGroup()
  if (!group) return
  const prefs = loadPrefs()
  savePrefs({
    selectedProxyNodesByGroup: {
      ...(prefs.selectedProxyNodesByGroup || {}),
      [group]: nodes,
    },
  })
}

function activateTab(tabId) {
  state.activeTab = tabId
  document.querySelectorAll('.tab-btn').forEach((button) => {
    button.classList.toggle('active', button.dataset.tab === tabId)
  })
  document.querySelectorAll('.tab-panel').forEach((panel) => {
    panel.classList.toggle('active', panel.id === tabId)
  })
}

function renderProxyNodes(groupName) {
  const group = (state.proxyOptions.groups || []).find((item) => item.name === groupName)
  const nodes = (group && group.nodes) || []
  const root = document.getElementById('proxyNodesSelect')
  const summaryRoot = document.getElementById('proxyNodeSummary')
  const prefs = loadPrefs()
  const savedNodes = ((prefs.selectedProxyNodesByGroup || {})[groupName] || []).filter((name) => nodes.includes(name))
  summaryRoot.textContent = nodes.length ? `当前分组共 ${nodes.length} 个节点` : '当前分组没有可选节点'
  if (!nodes.length) {
    root.innerHTML = '<div class="proxy-node-empty">当前分组没有可选节点</div>'
    document.getElementById('proxyNodesInfo').textContent = '节点 0 个，已选 0 个'
    renderSelectedProxyInfo()
    return
  }
  root.innerHTML = nodes.map((name) => `
    <label class="proxy-radio proxy-node-radio ${savedNodes.includes(name) ? 'checked' : ''} ${state.running ? 'disabled' : ''}">
      <input type="checkbox" name="proxyNode" value="${name}" ${savedNodes.includes(name) ? 'checked' : ''} ${state.running ? 'disabled' : ''}>
      <span>${name}</span>
    </label>
  `).join('')
  root.querySelectorAll('input[name="proxyNode"]').forEach((input) => {
    input.addEventListener('change', () => {
      input.closest('.proxy-node-radio')?.classList.toggle('checked', input.checked)
      document.getElementById('proxyNodesInfo').textContent = `节点 ${nodes.length} 个，已选 ${selectedProxyNodes().length} 个`
      renderSelectedProxyInfo()
    })
  })
  document.getElementById('proxyNodesInfo').textContent = `节点 ${nodes.length} 个，已选 ${savedNodes.length} 个`
  renderSelectedProxyInfo()
}

function renderProxyOptions(payload = {}) {
  state.proxyOptions = payload
  const groups = payload.groups || []
  const prefs = loadPrefs()
  const savedGroup = prefs.proxyGroup || ''
  const defaultGroup = groups.some((group) => group.name === savedGroup) ? savedGroup : (payload.default_group || (groups[0] && groups[0].name) || '')
  const radios = document.getElementById('proxyGroupRadios')
  radios.innerHTML = groups.map((group) => `
    <label class="proxy-radio">
      <input type="radio" name="proxyGroup" value="${group.name}" ${group.name === defaultGroup ? 'checked' : ''}>
      <span>${group.name}</span>
    </label>
  `).join('')
  document.getElementById('proxyConfigInfo').textContent = payload.config_path || ''
  radios.querySelectorAll('input[name="proxyGroup"]').forEach((input) => {
    input.addEventListener('change', () => {
      savePrefs({ proxyGroup: input.value })
      renderProxyNodes(input.value)
    })
  })
  renderProxyNodes(defaultGroup)
}

function formatExpiry(value) {
  if (!value) return ''
  const d = new Date(Number(value) * 1000)
  return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleString('zh-CN', { hour12: false })
}

function renderRows(items = []) {
  state.rows = items
  const body = document.getElementById('rows')
  body.innerHTML = items.map((row) => {
    const subPlan = row.subscription_plan || ''
    const subExpiry = row.subscription_expires_at ? new Date(row.subscription_expires_at).toLocaleDateString('zh-CN') : ''
    const used5h = row.codex_5h_used_percent != null ? `${row.codex_5h_used_percent}%` : ''
    const used7d = row.codex_7d_used_percent != null ? `${row.codex_7d_used_percent}%` : ''
    return `
    <tr>
      <td>${row.source_row}</td>
      <td class="status-${row.status}">${row.status}</td>
      <td>${row.openai_email || row.account || ''}</td>
      <td>${subPlan || row.plan_type || ''}</td>
      <td>${subExpiry}</td>
      <td>${used5h}</td>
      <td>${used7d}</td>
      <td>${formatExpiry(row.oauth_expires_at)}</td>
      <td>${row.last_error || ''}</td>
    </tr>`
  }).join('')
}

function renderPager(pagination = {}) {
  state.page = pagination.page || 1
  state.pageSize = pagination.page_size || 20
  state.pages = pagination.pages || 1
  state.total = pagination.total || 0
  document.getElementById('pageInfo').textContent = `第 ${state.page} / ${state.pages} 页，共 ${state.total} 条`
  document.getElementById('pageSizeSelect').value = String(state.pageSize)
  document.getElementById('prevPageBtn').disabled = state.page <= 1
  document.getElementById('nextPageBtn').disabled = state.page >= state.pages
}

function renderLogs(items = []) {
  const root = document.getElementById('logs')
  const sorted = [...items].sort((a, b) => Number(b.seq || 0) - Number(a.seq || 0))
  state.logItems = sorted
  state.lastLogSeq = sorted.reduce((maxSeq, item) => Math.max(maxSeq, Number(item.seq || 0)), 0)
  if (!items.length) {
    root.innerHTML = '<div class="log-empty">暂无日志</div>'
    root.scrollTop = 0
    return
  }
  root.innerHTML = sorted.map((item) => `<div class="log-line">${item.ts} [${item.level}] ${item.message}</div>`).join('')
  root.scrollTop = 0
}

function setFollowLatestLogs(enabled) {
  state.followLatestLogs = enabled
}

function appendLiveLog(item) {
  if (!state.followLatestLogs) return
  const seq = Number(item.seq || 0)
  if (seq <= state.lastLogSeq) return
  state.lastLogSeq = seq
  const items = [item, ...state.logItems.filter((existing) => Number(existing.seq || 0) !== seq)]
  state.logItems = items
  renderLogs(items)
  const message = String(item.message || '')
  if (
    message.includes('测试通过') ||
    message.includes('授权失败') ||
    message.includes('任务失败') ||
    message.includes('重新连接完成') ||
    message.includes('任务已结束')
  ) {
    scheduleRefresh()
  }
}

function scheduleRefresh() {
  if (state.refreshTimer) window.clearTimeout(state.refreshTimer)
  state.refreshTimer = window.setTimeout(() => {
    state.refreshTimer = null
    refresh()
  }, 150)
}

function connectLogStream() {
  if (state.logStream) state.logStream.close()
  state.logStream = new EventSource(`/api/task/logs/stream?after=${state.lastLogSeq}`)
  state.logStream.onmessage = (event) => {
    try {
      appendLiveLog(JSON.parse(event.data))
    } catch (_) {
    }
  }
  state.logStream.onerror = () => {
    if (state.logStream) state.logStream.close()
    window.setTimeout(connectLogStream, 1500)
  }
}

async function refresh() {
  const accounts = await api(`/api/accounts?page=${state.page}&page_size=${state.pageSize}`)
  const task = await api('/api/task')
  renderTaskState(task)
  renderSummary(accounts.summary)
  renderRows(accounts.items)
  renderPager(accounts.pagination || {})
  if (state.followLatestLogs) {
    const taskLogs = await api('/api/task/logs?page_size=0')
    renderLogs(taskLogs.items || [])
  }
}

async function loadProxyOptions() {
  const payload = await api('/api/proxy/options')
  renderProxyOptions(payload)
}

async function importFile(file) {
  const form = new FormData()
  form.append('file', file)
  await api('/api/import', { method: 'POST', body: form })
  await refresh()
}

async function clearAccounts() {
  await postJson('/api/accounts/clear', {})
  await refresh()
}

async function importProxyFile(file) {
  const form = new FormData()
  form.append('file', file)
  await api('/api/proxy/import', { method: 'POST', body: form })
  await loadProxyOptions()
  await refresh()
}

async function postJson(url, payload) {
  await api(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) })
  await refresh()
}

async function exportSub2() {
  const response = await api('/api/export-sub2', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ source_rows: [] }),
  })
  const blob = await response.blob()
  const disposition = response.headers.get('content-disposition') || ''
  const match = disposition.match(/filename="?([^";]+)"?/)
  const name = match ? match[1] : 'accountflow-redeem-sub2.json'
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  URL.revokeObjectURL(url)
}

document.getElementById('fileInput').addEventListener('change', async (event) => {
  const file = event.target.files[0]
  if (file) await importFile(file)
  event.target.value = ''
})
document.getElementById('proxyFileInput').addEventListener('change', async (event) => {
  const file = event.target.files[0]
  if (file) await importProxyFile(file)
  event.target.value = ''
})
document.getElementById('refreshQuotaBtn').addEventListener('click', () => postJson('/api/refresh-quota', { source_rows: [] }))
document.getElementById('renewBtn').addEventListener('click', () => {
  const workers = Number(document.getElementById('workersInput').value || 2)
  const proxy_group = currentProxyGroup()
  const selected_node_names = selectedProxyNodes()
  return postJson('/api/renew', { source_rows: [], workers, proxy_group, selected_node_names })
})
const stopBtn = document.getElementById('stopBtn')
if (stopBtn) {
  stopBtn.addEventListener('click', async () => {
    await postJson('/api/renew/stop', {})
  })
}
document.getElementById('clearAccountsBtn').addEventListener('click', clearAccounts)
document.getElementById('exportBtn').addEventListener('click', exportSub2)
document.getElementById('prevPageBtn').addEventListener('click', async () => { if (state.page > 1) { state.page -= 1; await refresh() } })
document.getElementById('nextPageBtn').addEventListener('click', async () => { if (state.page < state.pages) { state.page += 1; await refresh() } })
document.getElementById('pageSizeSelect').addEventListener('change', async (event) => { state.pageSize = Number(event.target.value); state.page = 1; await refresh() })
document.getElementById('workersInput').addEventListener('change', () => {
  savePrefs({ workers: Number(document.getElementById('workersInput').value || 1) })
  renderProxyNodes(currentProxyGroup())
})
document.querySelectorAll('.tab-btn').forEach((button) => {
  button.addEventListener('click', () => {
    savePrefs({ activeTab: button.dataset.tab })
    activateTab(button.dataset.tab)
  })
})

const prefs = loadPrefs()
if (prefs.workers) {
  document.getElementById('workersInput').value = String(prefs.workers)
}
if (prefs.activeTab) {
  activateTab(prefs.activeTab)
}

loadProxyOptions().then(() => refresh()).then(connectLogStream)
setInterval(refresh, 4000)
window.addEventListener('beforeunload', () => {
  if (state.logStream) state.logStream.close()
})
