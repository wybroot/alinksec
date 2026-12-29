import { formatAssetBytes } from './asset-collection.js'
import { parseTimestamp } from './hostTelemetry.js'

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
  const manualPaused = Boolean(resource.manual_paused)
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
  if (manualPaused && !samplingOk) {
    statusLabel = `人工暂停采集 · 采样失败（${factor}x 保守退避）`
    tagType = 'danger'
  } else if (manualPaused && factor > 1) {
    statusLabel = `人工暂停采集 · 资源退避（${factor}x）`
    tagType = 'warning'
  } else if (manualPaused) {
    statusLabel = '已人工暂停采集'
    tagType = 'warning'
  } else if (!samplingOk) {
    statusLabel = `采样失败（${factor}x 保守退避）`
    tagType = 'danger'
  } else if (factor > 1) {
    statusLabel = `资源退避中（${factor}x，后台采集降频）`
    tagType = 'warning'
  } else if (scanActive) {
    statusLabel = '正常（后台扫描运行中）'
    tagType = 'primary'
  }

  const queueStats = resource.queue_stats && typeof resource.queue_stats === 'object' ? resource.queue_stats : null
  const workdirUsage = resource.workdir_usage && typeof resource.workdir_usage === 'object' ? resource.workdir_usage : null
  const fmtMiB = n => (Number.isFinite(Number(n)) && Number(n) >= 0 ? `${(Number(n) / (1024 * 1024)).toFixed(1)} MiB` : '—')
  const extraParts = []
  let storagePressure = false
  if (queueStats) {
    const evicted = Number(queueStats.bulk_evicted || 0) + Number(queueStats.standard_evicted || 0) + Number(queueStats.critical_evicted || 0)
    const rejected = Number(queueStats.capacity_rejected || 0)
    if (rejected > 0 || Number(queueStats.critical_evicted || 0) > 0) storagePressure = true
    extraParts.push(`离线队列 ${fmtMiB(queueStats.bytes)}${evicted > 0 || rejected > 0 ? `（淘汰 ${evicted} / 拒收 ${rejected}）` : ''}`)
  }
  if (workdirUsage) {
    const rejects = Number(workdirUsage.budget_rejects || 0)
    if (rejects > 0) storagePressure = true
    const limitPart = Number(workdirUsage.hard_limit_bytes || 0) > 0 ? ` / ${fmtMiB(workdirUsage.hard_limit_bytes)}` : ''
    extraParts.push(`工作目录 ${fmtMiB(workdirUsage.total_bytes)}${limitPart}${rejects > 0 ? `（超预算拒收 ${rejects}）` : ''}`)
  }
  const quarantineReconcile = resource.quarantine_reconcile && typeof resource.quarantine_reconcile === 'object' ? resource.quarantine_reconcile : null
  if (quarantineReconcile) {
    const reviewReq = Number(quarantineReconcile.review_required || 0)
    const corruptMeta = Number(quarantineReconcile.corrupt_meta || 0)
    const repaired = Number(quarantineReconcile.promoted_active || 0) + Number(quarantineReconcile.rolled_back_prepared || 0)
    if (reviewReq > 0 || corruptMeta > 0) {
      extraParts.push(`隔离对账待人工复核 ${reviewReq} / 损坏元数据 ${corruptMeta}`)
      if (corruptMeta > 0) tagType = 'danger'
      else storagePressure = true
    } else if (repaired > 0) {
      extraParts.push(`隔离对账自动修复 ${repaired}`)
    }
  }
  if (storagePressure && tagType === 'success') {
    tagType = 'warning'
  }

  return {
    statusLabel,
    tagType,
    manualPaused,
    samplingLabel: samplingOk ? '采样正常' : '采样失败（保守退避）',
    backoffLabel: manualPaused
      ? `人工暂停（本地防护与心跳保持运行 · ${factor}x）`
      : (factor > 1 ? `${factor}x 退避（${reason}）` : `1x 正常（${reason}）`),
    detailText: `Agent 内存 ${rssMb} · Agent CPU ${cpuText}${scanActive ? ' · 扫描活跃' : ''}${manualPaused ? ' · 已暂停周期采集' : ''}${extraParts.length ? ` · ${extraParts.join(' · ')}` : ''}`,
  }
}

export function formatConfigIntegritySummary(cfg) {
  if (!cfg || typeof cfg !== 'object') {
    return {
      label: '正常（未发现配置篡改）',
      tagType: 'success',
      detailText: '受保护配置与可信基线一致',
    }
  }
  const shadow = String(cfg.shadow || '')
  const file = String(cfg.file || '配置副本')
  const reason = String(cfg.reason || '')
  const ts = cfg.observed_at ? ` · ${cfg.observed_at}` : ''
  const target = cfg.path ? `${file}（${cfg.path}）` : file
  if (shadow === 'restored') {
    return {
      label: '已自动恢复可信副本',
      tagType: 'warning',
      detailText: `${target} 发生 ${reason || '变更'}，已按可信快照恢复${ts}`,
    }
  }
  if (shadow === 'blocked') {
    return {
      label: '副本恢复受阻（需人工介入）',
      tagType: 'danger',
      detailText: `${target} 发生 ${reason || '异常'}，无法回写磁盘副本，当前继续使用受保护快照${ts}`,
    }
  }
  if (shadow === 'memory_snapshot_retained') {
    return {
      label: '受保护记录异常（仅内存快照生效）',
      tagType: 'danger',
      detailText: `${target} 发生 ${reason || '完整性异常'}，请按离线恢复流程核查并重建可信配置${ts}`,
    }
  }
  if (shadow === 'unapproved_file_ignored') {
    return {
      label: '未授权副本已忽略',
      tagType: 'warning',
      detailText: `${target} 发生 ${reason || '未授权变更'}，Agent 已忽略未授权副本${ts}`,
    }
  }
  return {
    label: `已记录防篡改事件（${shadow || cfg.action || 'trusted_config_in_use'}）`,
    tagType: 'warning',
    detailText: `${target}${reason ? ` · ${reason}` : ''}${ts}`,
  }
}

export function formatSignatureUpdateStatus(update) {
  if (!update) return '暂无特征库下发记录'
  const meta = commandStatusMeta(update.status)
  let message = update.message || ''
  if (message.startsWith('{')) {
    try {
      const receipt = JSON.parse(message)
      const mode = { full: '全量更新', delta: '增量更新', 'already-current': '版本已一致' }[receipt.mode]
      if (mode) {
        const size = receipt.downloaded_bytes > 0 ? formatAssetBytes(receipt.downloaded_bytes) : ''
        message = [mode, receipt.version, size, receipt.fallback].filter(Boolean).join(' · ')
      }
    } catch { /* retain older text receipts */ }
  }
  const date = parseTimestamp(update.finished_at || update.sent_at || update.created_at)
  return [meta.label, message, date?.toLocaleString('zh-CN', { hour12:false })].filter(Boolean).join(' · ')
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
