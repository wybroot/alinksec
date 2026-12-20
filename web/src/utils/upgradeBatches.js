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

export function hostPlatformKey(host) {
  if (!host) return ''
  let os = ''
  const osType = Number(host.osType ?? host.os_type ?? 0)
  if (osType === 1) os = 'linux'
  else if (osType === 2) os = 'windows'
  else {
    const label = String(host.os || host.os_version || '').toLowerCase()
    if (label.includes('windows')) os = 'windows'
    else if (label && label !== '—') os = 'linux'
  }
  const rawArch = String(host.arch || '').trim().toLowerCase()
  const arch = rawArch === 'x86_64' || rawArch === 'amd64'
    ? 'amd64'
    : (rawArch === 'aarch64' || rawArch === 'arm64' ? 'arm64' : '')
  if (!os || !arch) return ''
  return `${os}-${arch}`
}

export function sortDispatchHosts(hosts, targetPlatform = '') {
  const target = String(targetPlatform || '').trim().toLowerCase()
  const rank = (h) => {
    const plat = hostPlatformKey(h)
    const matched = Boolean(target && plat && plat === target)
    const online = h?.connectionStatus === 'online'
    if (matched && online) return 0
    if (matched) return 1
    if (!plat && online) return 2
    if (online) return 3
    return 4
  }
  return [...(hosts || [])].sort((a, b) => {
    const diff = rank(a) - rank(b)
    if (diff !== 0) return diff
    return String(a?.host || a?.agentId || '').localeCompare(String(b?.host || b?.agentId || ''))
  })
}

export function mergeDispatchAgentIds(selectedIds = [], manualText = '') {
  const seen = new Set()
  const merged = []
  for (const id of selectedIds || []) {
    const trimmed = String(id || '').trim()
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed)
      merged.push(trimmed)
    }
  }
  for (const token of String(manualText || '').split(/[\n,，\s]+/)) {
    const trimmed = token.trim()
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed)
      merged.push(trimmed)
    }
  }
  return merged
}
