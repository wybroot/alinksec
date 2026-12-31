import test from 'node:test'
import assert from 'node:assert/strict'
import {
  auditQuery,
  formatAuditAction,
  formatAuditTarget,
  formatBusinessOutcome,
  formatAuditHealthWarning,
  isCriticalAudit
} from '../src/utils/auditLog.js'

test('formatAuditAction maps known actions and falls back gracefully', () => {
  assert.equal(formatAuditAction({ action: 'protect_action', method: 'POST' }), '下发防护处置')
  assert.equal(formatAuditAction({ action: 'evidence_download', method: 'GET' }), '下载取证样本')
  assert.equal(formatAuditAction({ action: 'ops_health_check', method: 'POST' }), '执行平台健康巡检')
  assert.equal(formatAuditAction({ action: 'host_group_create', method: 'POST' }), '创建主机分组')
  assert.equal(formatAuditAction({ action: 'host_group_assign', method: 'PUT' }), '分配主机分组')
  assert.equal(formatAuditAction({ action: 'agent_cert_rotate', method: 'POST' }), '轮换 Agent 证书')
  assert.equal(formatAuditAction({ action: 'ops_retention_run', method: 'POST' }), '执行数据归档清理')
  assert.equal(formatAuditAction({ action: 'custom_op', method: 'POST' }), 'custom_op')
  assert.equal(formatAuditAction({ method: 'DELETE' }), 'DELETE')
})

test('formatAuditTarget combines target_type, target_id, and detail_summary without leaks', () => {
  assert.equal(
    formatAuditTarget({ target_type: 'agent', target_id: 'a-1', detail_summary: 'action=isolate' }),
    'agent:a-1 · action=isolate'
  )
  assert.equal(formatAuditTarget({ path: '/api/protect/actions' }), '/api/protect/actions')
})

test('formatBusinessOutcome distinguishes HTTP 200 business rejection from success', () => {
  assert.deepEqual(formatBusinessOutcome({ status: 200, business_ok: 1, error_code: 0 }), {
    label: '成功 (200)',
    type: 'success',
    ok: true
  })
  assert.deepEqual(formatBusinessOutcome({ status: 200, business_ok: false, error_code: 30001 }), {
    label: '失败 · 错误码 30001',
    type: 'danger',
    ok: false
  })
})

test('formatAuditHealthWarning flags write failures and hides when healthy', () => {
  assert.equal(formatAuditHealthWarning({ healthy: true, writeFailures: 0, criticalWriteFailures: 0 }), null)
  assert.match(
    formatAuditHealthWarning({
      healthy: false,
      writeFailures: 2,
      criticalWriteFailures: 1,
      lastFailureAction: 'evidence_download',
      lastFailureReason: 'read-only database'
    }),
    /累计失败 2 次（关键操作 1 次）.*evidence_download.*read-only database/
  )
  assert.equal(isCriticalAudit({ critical: 1 }), true)
  assert.equal(isCriticalAudit({ critical: false }), false)
})

test('audit filters snapshot exact IDs and retain explicit business failures', () => {
  const draft = { action: ' protect_action ', targetId: ' host-1 ', commandId: ' cmd-3 ', businessOk: false, criticalOnly: true }
  const query = auditQuery(draft)
  draft.targetId = 'new edit'
  assert.deepEqual(query, { action: 'protect_action', targetId: 'host-1', commandId: 'cmd-3', businessOk: false, critical: true })
  assert.deepEqual(auditQuery({ action: null, targetId: '  ', commandId: '', businessOk: null, criticalOnly: false }), {})
})

test('audit acceptance does not claim delivery or retention success', () => {
  for (const action of ['notify_channel_test', 'notify_delivery_retry', 'ops_retention_run']) {
    assert.equal(formatBusinessOutcome({ action, status: 200, business_ok: true }).label, '已受理')
    assert.equal(formatBusinessOutcome({ action, status: 500, business_ok: false }).ok, false)
  }
})
