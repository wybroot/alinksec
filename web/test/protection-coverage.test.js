import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { fetchProtectionCoverage } from '../src/api/index.js'
import {
  coverageStateLabel,
  coverageStateType,
  effectiveActionLabel,
  engineIssueLabel,
  isEffectiveEngine,
  isEffectiveState,
  policyApplyLabel,
} from '../src/utils/protectionCoverage.js'

const webRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')

test('fetchProtectionCoverage queries /api/protect/coverage with pagination and filter', async () => {
  const oldFetch = globalThis.fetch
  const oldStorage = globalThis.localStorage
  const paths = []
  globalThis.localStorage = { getItem: () => null }
  globalThis.fetch = async (path) => {
    paths.push(path)
    return {
      ok: true,
      status: 200,
      json: async () => ({
        code: 0,
        data: { expected_policy_version: 'v4', items: [], total: 0, page: 2, page_size: 20 },
      }),
    }
  }
  try {
    const res = await fetchProtectionCoverage(2, 20, 'web-01', 'outdated')
    assert.deepEqual(paths, ['/api/protect/coverage?page=2&pageSize=20&state=outdated&keyword=web-01'])
    assert.equal(res.expected_policy_version, 'v4')
  } finally {
    globalThis.fetch = oldFetch
    globalThis.localStorage = oldStorage
  }
})

test('non-ready states never report as effective or success', () => {
  for (const bad of ['offline', 'failed', 'outdated', 'stale', 'unsupported', 'degraded', 'unavailable', 'disabled', 'unknown', 'not_applicable']) {
    assert.equal(isEffectiveState(bad), false, `state ${bad} must not be effective`)
    assert.notEqual(coverageStateType(bad), 'success', `state ${bad} must not render as success`)
    assert.equal(isEffectiveEngine({ applicable: true, effective: false, state: bad }), false)
    assert.ok(coverageStateLabel(bad).length > 0)
  }
  assert.equal(isEffectiveState('effective'), true)
  assert.equal(isEffectiveState('ready'), true)
  assert.equal(coverageStateType('effective'), 'success')
  assert.equal(isEffectiveEngine({ applicable: true, effective: true, state: 'ready' }), true)
  assert.equal(isEffectiveEngine({ applicable: false, effective: true, state: 'ready' }), false)
  assert.equal(policyApplyLabel('failed'), '应用失败')
  assert.equal(effectiveActionLabel('isolate_only'), '仅隔离')
  assert.equal(effectiveActionLabel('unknown'), '动作未知')
  assert.equal(effectiveActionLabel('alert_only'), '仅告警')
  assert.equal(effectiveActionLabel('kill'), '结束进程')
  assert.equal(effectiveActionLabel('restore'), '自动恢复')
  assert.equal(effectiveActionLabel('block_ip'), '限时封禁')
  assert.match(engineIssueLabel('auth_log_missing'), /不存在/)
  assert.match(engineIssueLabel('auth_log_unreadable'), /不可读.*读取权限.*符号链接/)
  assert.match(engineIssueLabel('auth_log_not_regular'), /普通文件/)
  assert.match(engineIssueLabel('auth_log_cursor_invalid'), /游标.*完整性.*写权限.*磁盘空间/)
  assert.match(engineIssueLabel('auth_log_unavailable'), /日志源/)
  assert.match(engineIssueLabel('auth_log_delivery_blocked'), /交付受阻/)
  assert.match(engineIssueLabel('auth_log_partial_delivery_blocked'), /部分认证日志源/)
  assert.match(engineIssueLabel('auth_log_stalled'), /停滞/)
  assert.match(engineIssueLabel('auth_log_partial_stalled'), /部分认证日志源/)
  assert.equal(engineIssueLabel('custom_issue'), 'custom_issue')
  assert.equal(engineIssueLabel(''), '')
})

test('ProtectionCoverage.vue mobile host cards render per-rule state, effective_action and issue details (REV-015/017)', () => {
  const src = readFileSync(resolve(webRoot, 'src/components/ProtectionCoverage.vue'), 'utf8')
  const mobileStart = src.indexOf('v-if="mobile"')
  const desktopStart = src.indexOf('<el-table v-else')
  assert.ok(mobileStart > 0 && desktopStart > mobileStart)
  const mobileBlock = src.slice(mobileStart, desktopStart)
  assert.equal(mobileBlock.includes('v-for="r in row.rules"'), true)
  assert.equal(mobileBlock.includes('coverageStateLabel(r.state)'), true)
  assert.equal(mobileBlock.includes('effectiveActionLabel(r.effective_action)'), true)
  assert.equal(mobileBlock.includes('engineIssueLabel(r.issue)'), true)
})
