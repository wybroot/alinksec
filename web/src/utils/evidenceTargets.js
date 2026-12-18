export const EVIDENCE_HEARTBEAT_MAX_AGE_MS = 120_000

export function parseHeartbeatTime(value) {
  if (value === null || value === undefined || value === '') return NaN
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return NaN
    return value < 1e12 ? value * 1000 : value
  }
  const text = String(value).trim()
  if (!text) return NaN
  if (/^\d+$/.test(text)) {
    const n = Number(text)
    if (!Number.isFinite(n)) return NaN
    return n < 1e12 ? n * 1000 : n
  }
  const normalized = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(\.\d+)?$/.test(text)
    ? text.replace(' ', 'T') + 'Z'
    : text
  return Date.parse(normalized)
}

export function isEvidenceHeartbeatFresh(host, nowMs = Date.now()) {
  const hb = parseHeartbeatTime(host?.last_heartbeat)
  if (!Number.isFinite(hb)) return false
  return nowMs - hb <= EVIDENCE_HEARTBEAT_MAX_AGE_MS
}

export function evidenceTargetStatus(host, nowMs = Date.now()) {
  if (!host) return { available: false, code: 'missing', reason: '主机不可用' }
  if (Number(host.status) !== 1) return { available: false, code: 'offline', reason: '离线' }
  if (![1, 2].includes(Number(host.os_type))) return { available: false, code: 'unsupported_os', reason: '系统不支持' }
  if (Number(host.evidence_contract) !== 1) return { available: false, code: 'legacy_agent', reason: '需升级 Agent' }
  if (!isEvidenceHeartbeatFresh(host, nowMs)) return { available: false, code: 'heartbeat_expired', reason: '心跳已过期（超过 2 分钟）' }
  return { available: true, code: 'ready', reason: '' }
}

export function evidenceTargetOptionLabel(host, nowMs = Date.now()) {
  const status = evidenceTargetStatus(host, nowMs)
  const name = host?.hostname || host?.agent_id || '未知主机'
  return status.available ? name : `${name}（${status.reason}）`
}
