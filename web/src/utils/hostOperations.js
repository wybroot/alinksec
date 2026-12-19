export const PROCESS_SNAPSHOT_STALE_MS = 10 * 60 * 1000

const COMMAND_STATUS_META = {
  0: { label: '等待派发', type: 'info' },
  1: { label: '已发送', type: 'warning' },
  2: { label: 'Agent 已接收', type: 'warning' },
  3: { label: '执行中', type: 'primary' },
  4: { label: '已完成', type: 'success' },
  5: { label: '执行失败', type: 'danger' },
  6: { label: '响应超时', type: 'warning' },
}

export function commandStatusMeta(status) {
  return COMMAND_STATUS_META[Number(status)] || { label: '状态未知', type: 'info' }
}

function parseTimestampMs(value) {
  if (value === null || value === undefined || value === '') return NaN
  if (typeof value === 'number') return Number.isFinite(value) ? (value < 1e12 ? value * 1000 : value) : NaN
  const text = String(value).trim()
  if (!text) return NaN
  const normalized = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(\.\d+)?$/.test(text)
    ? text.replace(' ', 'T') + 'Z'
    : text
  return Date.parse(normalized)
}

export function processKillEligibility(host, processRow, collections = [], nowMs = Date.now()) {
  if (!host || host.connectionStatus !== 'online') {
    return { allowed: false, code: 'offline', reason: '主机离线，无法核验进程实例' }
  }
  const contract = Number(host.processActionContract ?? host.process_action_contract ?? 0)
  if (contract !== 1) {
    return { allowed: false, code: 'legacy_agent', reason: '旧版 Agent 不支持进程实例核验，请先升级 Agent' }
  }
  const pid = Number(processRow?.pid || 0)
  if (!Number.isInteger(pid) || pid <= 1) {
    return { allowed: false, code: 'protected_pid', reason: '系统受保护 PID 禁止手动终止' }
  }
  const createTimeMs = Number(processRow?.create_time_ms || 0)
  if (!Number.isFinite(createTimeMs) || createTimeMs <= 0) {
    return { allowed: false, code: 'missing_create_time', reason: '进程启动时间未上报，无法绑定实例' }
  }
  const procState = Array.isArray(collections) ? collections.find(c => c?.category === 'processes') : null
  if (procState && procState.status && procState.status !== 'complete') {
    return { allowed: false, code: 'snapshot_incomplete', reason: '最近进程采集未完整完成，请先重新采集' }
  }
  const updatedMs = parseTimestampMs(processRow?.updated_at || procState?.succeeded_received_at)
  const stale = Number.isFinite(updatedMs) && (nowMs - updatedMs > PROCESS_SNAPSHOT_STALE_MS)
  if (stale) {
    return { allowed: true, stale: true, code: 'snapshot_stale', reason: '进程快照超过 10 分钟，建议先重新采集；下发时将强制校验启动时间与路径' }
  }
  return { allowed: true, stale: false, code: 'ready', reason: '' }
}

export function formatAgentResourceSummary(resource) {
  if (!resource || typeof resource !== 'object') {
    return {
      statusLabel: '尚未收到自适应事件（默认 1x 正常采样）',
      tagType: 'info',
      samplingLabel: '未上报异常',
      backoffLabel: '1x（未退避）',
      detailText: '',
    }
  }
  const factor = Math.max(1, Number(resource.factor || 1))
  const samplingOk = resource.sampling_ok !== false
  const reason = String(resource.reason || 'normal')
  const scanActive = Boolean(resource.scan_active)
  const rssMb = Number.isFinite(Number(resource.rss_bytes)) && Number(resource.rss_bytes) > 0
    ? `${(Number(resource.rss_bytes) / (1024 * 1024)).toFixed(1)} MiB`
    : '—'
  const cpuText = resource.cpu_ready && Number.isFinite(Number(resource.cpu_percent_single_core))
    ? `${Number(resource.cpu_percent_single_core).toFixed(1)}%（单核）`
    : '待采样'

  let statusLabel = '正常'
  let tagType = 'success'
  if (!samplingOk) {
    statusLabel = `采样失败（${factor}x 保守退避）`
    tagType = 'danger'
  } else if (factor > 1) {
    statusLabel = `资源退避中（${factor}x，后台采集降频）`
    tagType = 'warning'
  } else if (scanActive) {
    statusLabel = '正常（后台扫描运行中）'
    tagType = 'primary'
  }

  return {
    statusLabel,
    tagType,
    samplingLabel: samplingOk ? '采样正常' : '采样失败（保守退避）',
    backoffLabel: factor > 1 ? `${factor}x 退避（${reason}）` : `1x 正常（${reason}）`,
    detailText: `Agent 内存 ${rssMb} · Agent CPU ${cpuText}${scanActive ? ' · 扫描活跃' : ''}`,
  }
}

export function formatSignatureUpdateStatus(update) {
  if (!update) return '暂无特征库下发记录'
  const meta = commandStatusMeta(update.status)
  const msg = update.message ? `（${update.message}）` : ''
  const ts = update.finished_at || update.sent_at || update.created_at || ''
  return `${meta.label}${msg}${ts ? ` · ${ts}` : ''}`
}

const PROTECT_ACTION_LABELS = {
  KILL_PROCESS: '终止进程',
  BLOCK_IP: '封禁 IP',
  UNBLOCK_IP: '解封 IP',
  ISOLATE_HOST: '隔离主机',
  RESTORE_ISOLATION: '解除隔离',
}

export function formatProtectActionLabel(action) {
  return PROTECT_ACTION_LABELS[String(action || '')] || String(action || '—')
}

export function validateManualBlockIpInput(rawIp) {
  const ip = String(rawIp || '').trim()
  if (!ip) return '请输入目标 IP 地址'
  if (ip.length > 64 || ip.includes('/') || ip.includes('%') || /\s/.test(ip)) {
    return '仅支持单个合法 IPv4 或 IPv6 地址（不支持网段或域名）'
  }
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip)
  if (v4) {
    const octets = v4.slice(1).map(Number)
    if (octets.some(o => o < 0 || o > 255)) return 'IPv4 地址段超出 0-255 范围'
    if (octets[0] === 127) return '拒绝封禁回环地址'
    if (octets.every(o => o === 0)) return '拒绝封禁未指定地址 0.0.0.0'
    if (octets[0] === 169 && octets[1] === 254) return '拒绝封禁链路本地地址'
    if (octets[0] >= 224 && octets[0] <= 239) return '拒绝封禁组播地址'
    if (octets.every(o => o === 255)) return '拒绝封禁广播地址'
    return ''
  }
  if (ip.includes(':') && /^[0-9a-fA-F:.]+$/.test(ip)) {
    const lower = ip.toLowerCase()
    if (lower === '::1' || lower === '::' || lower.startsWith('fe80:') || lower.startsWith('ff')) {
      return '拒绝封禁回环、未指定、链路本地或组播 IPv6 地址'
    }
    return ''
  }
  return '仅支持单个合法 IPv4 或 IPv6 地址（不支持网段或域名）'
}
