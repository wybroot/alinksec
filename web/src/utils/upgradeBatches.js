const UPGRADE_OUTCOME_META = {
  pending_offline: { label: '离线待派发', type: 'info' },
  pending_queued: { label: '排队待派发', type: 'info' },
  sent: { label: '已发送待接收', type: 'warning' },
  received: { label: 'Agent 已接收', type: 'warning' },
  running: { label: '升级执行中', type: 'primary' },
  succeeded: { label: '升级成功', type: 'success' },
  rolled_back: { label: '失败已回退', type: 'warning' },
  failed_manual_check: { label: '失败需人工检查', type: 'danger' },
  timeout_unconfirmed: { label: '响应超时（结果待确认）', type: 'warning' },
}

export function upgradeOutcomeMeta(outcome) {
  return UPGRADE_OUTCOME_META[String(outcome || '')] || { label: '状态未知', type: 'info' }
}

export function formatUpgradeDispatchMessage(resp, fallbackCount = 0) {
  const total = Number(resp?.queued ?? resp?.dispatched ?? fallbackCount)
  const batchId = resp?.batchId ? `批次 ${resp.batchId}` : '升级批次'
  const online = resp?.onlineCount
  const offline = resp?.offlineCount
  if (typeof online === 'number' && typeof offline === 'number') {
    return `已创建${batchId}（共 ${total} 台入队：当前在线 ${online} 台、离线待派发 ${offline} 台），可在下方按批次查看逐主机结果`
  }
  return `已创建${batchId}（共 ${total} 台入队），可在下方按批次查看逐主机结果`
}

export function hostPlatform(host) {
  const os = { 1: 'linux', 2: 'windows' }[host.osType]
  const arch = String(host.arch || '').toLowerCase()
  if (os && ['amd64', 'x64', 'x86_64'].includes(arch)) return os + '-amd64'
  if (os === 'linux' && ['arm64', 'aarch64'].includes(arch)) return 'linux-arm64'
  return ''
}

export function upgradeBlocker(host, pkg) {
  if (!hostPlatform(host) || hostPlatform(host) !== pkg.platform) return '平台不匹配'
  if (host.upgradePending) return '已有升级任务'
  if (host.ver === pkg.version) return '已是目标版本'
  if (host.upgradeContract !== 1) return '未上报升级看护能力'
  return ''
}

// Preserve the server's order within each rank and never pull the whole fleet.
export function sortDispatchHosts(hosts, pkg) {
  const rank = h => upgradeBlocker(h, pkg) ? 2 : h.connectionStatus === 'online' ? 0 : 1
  return [...hosts].sort((a, b) => rank(a) - rank(b))
}

export function parseDispatchIds(text) {
  return [...new Set(String(text || '').split(/[,，\s]+/).filter(Boolean))]
}

// Host search also matches names, IPs and partial IDs. Only accept exact IDs.
export async function resolveDispatchHosts(ids, pkg, search) {
  const hosts = []
  const errors = []
  for (const id of ids) {
    const result = await search(id)
    const match = result.list.find(h => h.agentId === id)
    const reason = match ? upgradeBlocker(match, pkg) : '当前范围内未精确匹配'
    if (reason) errors.push(`${id}（${reason}）`)
    else hosts.push(match)
  }
  if (errors.length) throw new Error('本次未添加，请核对：' + errors.join('、'))
  return hosts
}
