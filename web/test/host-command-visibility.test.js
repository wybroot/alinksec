import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

import {
  commandStatusMeta,
  processKillEligibility,
  formatAgentResourceSummary,
  formatConfigIntegritySummary,
  formatSignatureUpdateStatus,
  formatProtectActionLabel,
  validateManualBlockIpInput,
} from '../src/utils/hostOperations.js'
import {
  fixTaskStatusDisplay,
  fixRecordStageDisplay,
} from '../src/utils/fixStatus.js'
import {
  hostPlatform, upgradeBlocker, upgradeOutcomeMeta,
  formatUpgradeDispatchMessage,
} from '../src/utils/upgradeBatches.js'

const webRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')

test('REV-022 / BKL-010 / BKL-020 / BKL-045 host process-kill eligibility, resource and signature visibility', () => {
  const now = Date.parse('2026-12-18T19:00:00.000Z')
  const onlineHost = { connectionStatus: 'online', processActionContract: 1 }
  const legacyHost = { connectionStatus: 'online', processActionContract: 0 }
  const offlineHost = { connectionStatus: 'offline', processActionContract: 1 }
  const freshProc = { pid: 4321, name: 'miner', create_time_ms: now - 60_000, updated_at: '2026-12-18 18:59:00.000' }
  const staleProc = { pid: 4321, name: 'miner', create_time_ms: now - 60_000, updated_at: '2026-12-18 18:40:00.000' }
  const noTimeProc = { pid: 4321, name: 'miner', create_time_ms: 0 }
  const pid1 = { pid: 1, name: 'systemd', create_time_ms: now - 60_000 }
  const completeCollections = [{ category: 'processes', status: 'complete' }]
  const failedCollections = [{ category: 'processes', status: 'failed' }]

  assert.equal(processKillEligibility(onlineHost, freshProc, completeCollections, now).allowed, true)
  assert.equal(processKillEligibility(onlineHost, freshProc, completeCollections, now).stale, false)
  assert.equal(processKillEligibility(onlineHost, staleProc, completeCollections, now).stale, true)
  assert.equal(processKillEligibility(legacyHost, freshProc, completeCollections, now).code, 'legacy_agent')
  assert.equal(processKillEligibility(offlineHost, freshProc, completeCollections, now).code, 'offline')
  assert.equal(processKillEligibility(onlineHost, noTimeProc, completeCollections, now).code, 'missing_create_time')
  assert.equal(processKillEligibility(onlineHost, pid1, completeCollections, now).code, 'protected_pid')
  assert.equal(processKillEligibility(onlineHost, freshProc, failedCollections, now).code, 'snapshot_incomplete')

  const backingOff = formatAgentResourceSummary({
    factor: 4,
    reason: 'cpu_high',
    sampling_ok: true,
    cpu_ready: true,
    cpu_percent_single_core: 18.5,
    rss_bytes: 96 * 1024 * 1024,
    scan_active: true,
  })
  assert.equal(backingOff.tagType, 'warning')
  assert.match(backingOff.statusLabel, /4x/)
  assert.match(backingOff.detailText, /96\.0 MiB/)

  const samplingFailed = formatAgentResourceSummary({ factor: 2, reason: 'sampling_failed', sampling_ok: false })
  assert.equal(samplingFailed.tagType, 'danger')
  assert.match(samplingFailed.samplingLabel, /采样失败/)

  assert.match(formatSignatureUpdateStatus({ status: 4, message: 'updated', finished_at: '2026-12-18 19:00:00' }), /已完成/)
  assert.equal(commandStatusMeta(6).label, '响应超时')

  const hostsVue = readFileSync(resolve(webRoot, 'src/views/Hosts.vue'), 'utf8')
  assert.equal(hostsVue.includes('v20260820'), false)
  assert.equal(hostsVue.includes('hostPolicyVersion'), true)
  assert.equal(hostsVue.includes('hostVirusDbVersion'), true)
  assert.equal(hostsVue.includes('agentResourceSummary'), true)
  assert.equal(hostsVue.includes('终止进程'), true)
  assert.equal(hostsVue.includes('本机安全处置指令记录'), true)
})

test('BKL-026 config fix list and detail distinguish queued, sent, received, running, timeout and late success', () => {
  assert.equal(fixTaskStatusDisplay({ status: 1, type: 1, cmd_pending: 1, dispatched_records: 0 }).label, '等待派发')
  assert.equal(fixTaskStatusDisplay({ status: 1, type: 1, cmd_sent: 1, dispatched_records: 1 }).label, '已发送待接收')
  assert.equal(fixTaskStatusDisplay({ status: 1, type: 1, cmd_received: 1, dispatched_records: 1 }).label, 'Agent 已接收')
  assert.equal(fixTaskStatusDisplay({ status: 1, type: 1, cmd_running: 1, dispatched_records: 1 }).label, '执行中')
  assert.match(fixTaskStatusDisplay({ status: 3, type: 1, ok_records: 1, failed_records: 0, late_ok_records: 1 }).label, /含迟到成功/)

  assert.equal(fixRecordStageDisplay({ status: 0, command_status: 0, command_retry_count: 0 }).label, '等待派发')
  assert.equal(fixRecordStageDisplay({ status: 0, command_status: 1, command_retry_count: 0 }).label, '已发送待接收')
  assert.equal(fixRecordStageDisplay({ status: 0, command_status: 2, command_retry_count: 0 }).label, 'Agent 已接收')
  assert.equal(fixRecordStageDisplay({ status: 0, command_status: 3, command_retry_count: 0 }).label, 'Agent 执行中')
  assert.equal(fixRecordStageDisplay({ status: 5, command_status: 6, command_retry_count: 0, command_sent_at: null }).label, '超时未派发')
  assert.equal(fixRecordStageDisplay({ status: 5, command_status: 6, command_retry_count: 1, command_sent_at: '2026-12-18 19:00:00' }).label, '已派发，结果待确认')
  assert.equal(fixRecordStageDisplay({ status: 1, command_status: 6 }, { status: 3 }).label, '迟到复核成功（原任务曾超时）')

  const baselineVue = readFileSync(resolve(webRoot, 'src/views/Baseline.vue'), 'utf8')
  assert.equal(baselineVue.includes('Agent 执行中，完成后可在'), false)
  assert.equal(baselineVue.includes('fixRecordStageDisplay'), true)
})

test('BKL-032 upgrade batches expose per-host outcomes without extra mount-time requests', () => {
  assert.equal(upgradeOutcomeMeta('pending_offline').label, '离线待派发')
  assert.equal(upgradeOutcomeMeta('succeeded').label, '升级成功')
  assert.equal(upgradeOutcomeMeta('rolled_back').label, '失败已回退')
  assert.equal(upgradeOutcomeMeta('failed_manual_check').label, '失败需人工检查')
  assert.equal(upgradeOutcomeMeta('timeout_unconfirmed').label, '响应超时（结果待确认）')

  const msg = formatUpgradeDispatchMessage({ batchId: 'b-100', queued: 4, onlineCount: 3, offlineCount: 1 })
  assert.match(msg, /批次 b-100/)
  assert.match(msg, /当前在线 3 台、离线待派发 1 台/)

  const systemVue = readFileSync(resolve(webRoot, 'src/views/System.vue'), 'utf8')
  assert.equal(systemVue.includes('升级批次与逐主机结果'), true)
  assert.equal(systemVue.includes('upgradeOutcomeMeta'), true)
  const loadUpgradeBlock = systemVue.slice(systemVue.indexOf('async function loadUpgrade()'), systemVue.indexOf('async function loadUpgradeBatches()'))
  assert.equal(loadUpgradeBlock.includes('fetchUpgradeBatches'), false)
})

test('BKL-026 manual IP block/unblock validation and BKL-035 policy sync audit trace stay on-demand', () => {
  assert.equal(validateManualBlockIpInput('203.0.113.55'), '')
  assert.equal(validateManualBlockIpInput('2001:db8::9'), '')
  assert.notEqual(validateManualBlockIpInput('127.0.0.1'), '')
  assert.notEqual(validateManualBlockIpInput('::1'), '')
  assert.notEqual(validateManualBlockIpInput('0.0.0.0'), '')
  assert.notEqual(validateManualBlockIpInput('169.254.169.254'), '')
  assert.notEqual(validateManualBlockIpInput('255.255.255.255'), '')
  assert.notEqual(validateManualBlockIpInput('203.0.113.0/24'), '')
  assert.notEqual(validateManualBlockIpInput('example.com'), '')

  assert.equal(formatProtectActionLabel('BLOCK_IP'), '封禁 IP')
  assert.equal(formatProtectActionLabel('UNBLOCK_IP'), '解封 IP')
  assert.equal(formatProtectActionLabel('KILL_PROCESS'), '终止进程')
  assert.equal(formatProtectActionLabel('ISOLATE_HOST'), '隔离主机')

  const apiJs = readFileSync(resolve(webRoot, 'src/api/index.js'), 'utf8')
  assert.equal(apiJs.includes('/protect/policy-syncs'), true)
  assert.equal(apiJs.includes('durationSec'), true)

  const hostsVue = readFileSync(resolve(webRoot, 'src/views/Hosts.vue'), 'utf8')
  assert.equal(hostsVue.includes('封禁 IP'), true)
  assert.equal(hostsVue.includes('解封 IP'), true)
  assert.equal(hostsVue.includes('validateManualBlockIpInput'), true)

  const systemVue = readFileSync(resolve(webRoot, 'src/views/System.vue'), 'utf8')
  assert.equal(systemVue.includes('查看同步批次'), true)
  assert.equal(systemVue.includes('fetchPolicySyncTrace'), true)
  assert.equal(systemVue.includes("action: l.action || ''"), true)
  const loadAuditBlock = systemVue.slice(systemVue.indexOf('async function loadAudit('), systemVue.indexOf('function openPolicySyncTrace'))
  assert.ok(loadAuditBlock.length > 0)
  assert.equal(loadAuditBlock.includes('fetchPolicySyncTrace'), false)
})

test('BKL-045 manual pause and config integrity recovery states render distinctly in host detail', () => {
  const pausedOnly = formatAgentResourceSummary({
    factor: 1,
    reason: 'normal',
    sampling_ok: true,
    manual_paused: true,
  })
  assert.equal(pausedOnly.tagType, 'warning')
  assert.equal(pausedOnly.manualPaused, true)
  assert.match(pausedOnly.statusLabel, /人工暂停采集/)

  const pausedAndBackingOff = formatAgentResourceSummary({
    factor: 4,
    reason: 'cpu_high',
    sampling_ok: true,
    manual_paused: true,
  })
  assert.equal(pausedAndBackingOff.tagType, 'warning')
  assert.match(pausedAndBackingOff.statusLabel, /人工暂停采集.*4x/)

  assert.equal(formatConfigIntegritySummary(null).tagType, 'success')
  assert.match(formatConfigIntegritySummary({ file: 'agent.yml', shadow: 'restored', reason: 'content_changed' }).label, /已自动恢复/)
  assert.equal(formatConfigIntegritySummary({ file: 'agent.yml', shadow: 'blocked', reason: 'missing_or_unsafe_file' }).tagType, 'danger')
  assert.match(formatConfigIntegritySummary({ file: 'agent.yml', shadow: 'blocked', reason: 'missing_or_unsafe_file' }).label, /恢复受阻/)
  assert.equal(formatConfigIntegritySummary({ file: 'trusted_state', shadow: 'memory_snapshot_retained', reason: 'trusted_state_changed' }).tagType, 'danger')
  assert.equal(formatConfigIntegritySummary({ file: 'policy.json', shadow: 'unapproved_file_ignored', reason: 'content_changed' }).tagType, 'warning')

  const hostsVue = readFileSync(resolve(webRoot, 'src/views/Hosts.vue'), 'utf8')
  assert.equal(hostsVue.includes('configIntegritySummary'), true)
  assert.equal(hostsVue.includes('配置防篡改'), true)

  const alertsVue = readFileSync(resolve(webRoot, 'src/views/Alerts.vue'), 'utf8')
  assert.equal(alertsVue.includes('binary_capture'), true)
  assert.equal(alertsVue.includes('查看样本捕获'), true)
  assert.equal(alertsVue.includes('样本捕获失败'), true)
})

test('BKL-028 / BKL-029 queue evictions and workdir budget telemetry surface in host resource summary', () => {
  const withPressure = formatAgentResourceSummary({
    factor: 1,
    reason: 'normal',
    sampling_ok: true,
    rss_bytes: 64 * 1024 * 1024,
    queue_stats: { bytes: 2 * 1024 * 1024, bulk_evicted: 3, standard_evicted: 1, critical_evicted: 0, capacity_rejected: 1 },
    workdir_usage: { total_bytes: 48 * 1024 * 1024, hard_limit_bytes: 480 * 1024 * 1024, budget_rejects: 0 },
  })
  assert.equal(withPressure.tagType, 'warning')
  assert.match(withPressure.detailText, /离线队列 2\.0 MiB（淘汰 4 \/ 拒收 1）/)
  assert.match(withPressure.detailText, /工作目录 48\.0 MiB \/ 480\.0 MiB/)

  const withQuarantineCorrupt = formatAgentResourceSummary({
    factor: 1,
    reason: 'normal',
    sampling_ok: true,
    quarantine_reconcile: { scanned_objects: 3, review_required: 1, corrupt_meta: 1, promoted_active: 0, rolled_back_prepared: 0 },
  })
  assert.equal(withQuarantineCorrupt.tagType, 'danger')
  assert.match(withQuarantineCorrupt.detailText, /隔离对账待人工复核 1 \/ 损坏元数据 1/)
})

test('host signature receipt summarizes the applied mode and download instead of raw JSON', () => {
  const message = JSON.stringify({ mode: 'delta', version: 'v3', downloaded_bytes: 3072, content_sha256: '0'.repeat(64) })
  assert.equal(formatSignatureUpdateStatus({ status: 4, message }), '已完成 · 增量更新 · v3 · 3.0 KiB')
  assert.match(formatSignatureUpdateStatus({ status: 5, message: '校验失败' }), /校验失败/)
})

test('upgrade selection respects platform, current version, pending commands and watchdog', () => {
  const host = { osType: 1, arch: 'x86_64', upgradeContract: 1, ver: '0.0.4' }
  const pkg = { platform: 'linux-amd64', version: '0.0.4+local.1' }
  assert.equal(upgradeBlocker(host, pkg), '')
  assert.equal(hostPlatform({ ...host, osType: 2, arch: 'x64' }), 'windows-amd64')
  assert.equal(hostPlatform({ ...host, arch: 'AARCH64' }), 'linux-arm64')
  assert.equal(hostPlatform({ ...host, osType: 2, arch: 'arm64' }), '')
  assert.equal(upgradeBlocker({ ...host, arch: 'arm64' }, pkg), '平台不匹配')
  assert.equal(upgradeBlocker({ ...host, upgradePending: true }, pkg), '已有升级任务')
  assert.equal(upgradeBlocker({ ...host, ver: pkg.version }, pkg), '已是目标版本')
  assert.match(upgradeBlocker({ ...host, upgradeContract: 0 }, pkg), /看护能力/)
})
