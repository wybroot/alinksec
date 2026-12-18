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
