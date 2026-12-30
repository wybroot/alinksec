import test from 'node:test'
import { effectScope, ref } from 'vue'
import { useUpstreamReview } from '../src/composables/useUpstreamReview.js'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

import {
  EVIDENCE_HEARTBEAT_MAX_AGE_MS,
  parseHeartbeatTime,
  isEvidenceHeartbeatFresh,
  evidenceTargetStatus,
  evidenceTargetOptionLabel,
} from '../src/utils/evidenceTargets.js'
import {
  upstreamReleaseStatus,
  upstreamSourceTrustMismatch,
} from '../src/utils/baselineUpstream.js'
import {
  evaluateScapTarget,
  partitionScapTargets,
  scapTargetSummary,
} from '../src/utils/scapTargets.js'
import {
  createWeakPasswordCoverageState,
  loadWeakPasswordCoveragePage,
  weakPasswordStaleNotice,
} from '../src/utils/weakPasswordCoverage.js'

const webRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')

test('REV-024 evidence targets enforce 120s heartbeat freshness across SQLite UTC and ISO timestamps', () => {
  const now = Date.parse('2026-12-18T19:00:00.000Z')
  assert.equal(parseHeartbeatTime('2026-12-18 18:58:00.000'), now - EVIDENCE_HEARTBEAT_MAX_AGE_MS)
  assert.equal(parseHeartbeatTime('2026-12-18T18:58:00.000Z'), now - EVIDENCE_HEARTBEAT_MAX_AGE_MS)

  const exact120 = { agent_id: 'a1', hostname: 'web-01', status: 1, os_type: 1, evidence_contract: 1, last_heartbeat: '2026-12-18 18:58:00.000' }
  const expired121 = { ...exact120, last_heartbeat: '2026-12-18 18:57:59.000' }
  const offline = { ...exact120, status: 2 }
  const legacy = { ...exact120, evidence_contract: 0 }

  assert.equal(isEvidenceHeartbeatFresh(exact120, now), true)
  assert.equal(evidenceTargetStatus(exact120, now).available, true)
  assert.equal(evidenceTargetOptionLabel(exact120, now), 'web-01')

  assert.equal(isEvidenceHeartbeatFresh(expired121, now), false)
  assert.equal(evidenceTargetStatus(expired121, now).code, 'heartbeat_expired')
  assert.match(evidenceTargetOptionLabel(expired121, now), /心跳已过期/)

  assert.equal(evidenceTargetStatus(offline, now).code, 'offline')
  assert.equal(evidenceTargetStatus(legacy, now).code, 'legacy_agent')

  const panel = readFileSync(resolve(webRoot, 'src/components/EvidencePanel.vue'), 'utf8')
  assert.equal(panel.includes('evidenceTargetStatus'), true)
  assert.equal(panel.includes('selectedTargetIssue'), true)
  assert.equal(panel.includes('preserveError: true'), true)
})

test('REV-025 baseline upstream status stays aligned across upstreams page and provenance banner', () => {
  const now = Date.parse('2026-12-18T19:00:00.000Z')
  const baseDetail = { configured: 1, enabled: 1, config_hash: 'cfg-new', receipt: { receipt_config: 'cfg-old', expires_at: now + 60_000 }, releases: [] }
  const rotatedRelease = { remote_status: 'active', receipt_config: 'cfg-old', expires_at: now + 60_000 }
  const provenanceEntry = { configured: 1, remote_status: 'active', receipt_config: 'cfg-old', source_config: 'cfg-new', expires_at: now + 60_000 }

  const detailState = upstreamReleaseStatus(rotatedRelease, baseDetail, now)
  const reviewState = upstreamReleaseStatus(provenanceEntry, null, now)
  assert.equal(detailState.adoptable, false)
  assert.equal(detailState.code, 'config_changed')
  assert.equal(detailState.label, '信任配置已变更')
  assert.equal(reviewState.code, detailState.code)
  assert.equal(upstreamSourceTrustMismatch(baseDetail), true)

  const pausedSameConfig = { configured: 1, enabled: 0, config_hash: 'cfg-same', receipt: { receipt_config: 'cfg-same', expires_at: now + 60_000 }, releases: [{ remote_status: 'active', receipt_config: 'cfg-same', expires_at: now + 60_000 }] }
  assert.equal(upstreamSourceTrustMismatch(pausedSameConfig), false)
  assert.equal(upstreamReleaseStatus(pausedSameConfig.releases[0], pausedSameConfig, now).adoptable, true)

  const removedSource = upstreamReleaseStatus(rotatedRelease, { configured: 0, config_hash: 'cfg-new' }, now)
  assert.equal(removedSource.code, 'unconfigured')
  assert.equal(removedSource.label, '来源配置已移除')

  const withdrawn = upstreamReleaseStatus({ remote_status: 'withdrawn', receipt_config: 'cfg-new', expires_at: now + 60_000 }, { configured: 1, config_hash: 'cfg-new' }, now)
  assert.equal(withdrawn.code, 'withdrawn')
  assert.equal(withdrawn.label, '上游已撤回')
  assert.match(withdrawn.reason, /上游内容已撤回/)

  const upstreamsVue = readFileSync(resolve(webRoot, 'src/views/BaselineUpstreams.vue'), 'utf8')
  const provenanceVue = readFileSync(resolve(webRoot, 'src/components/BaselineUpstreamProvenance.vue'), 'utf8')
  assert.equal(upstreamsVue.includes('upstreamReleaseStatus'), true)
  assert.equal(upstreamsVue.includes('upstreamSourceTrustMismatch'), true)
  assert.equal(provenanceVue.includes('upstreamReleaseStatus'), true)
})

test('REV-025 missing provenance fields never make an upstream version valid', () => {
  const active = { configured: true, remote_status: 'active', receipt_config: 'k', source_config: 'k', expires_at: Date.now() + 60000 }
  for (const field of Object.keys(active)) {
    assert.equal(upstreamReleaseStatus({ ...active, [field]: undefined }).code, 'unverified', field)
  }
  assert.equal(upstreamReleaseStatus(active, null, active.expires_at).code, 'expired')
})

test('REV-025 rechecks expiry before adoption even if a background tab delayed its timer', t => {
  const scope = effectScope()
  const now = Date.now()
  const active = { configured: 1, remote_status: 'active', receipt_config: 'k', source_config: 'k', expires_at: now + 60_000 }
  const pkg = ref({ upstream: [active, { ...active, expires_at: now + 120_000 }] })
  try {
    const gate = scope.run(() => useUpstreamReview(pkg, ref(true)))
    assert.equal(gate.blocked.value, false)
    t.mock.method(Date, 'now', () => active.expires_at)
    for (const action of ['approve', 'test', 'publish']) assert.match(gate.refusal(action), /过期/)
    for (const action of ['withdraw', 'reject']) assert.equal(gate.refusal(action), '')
    pkg.value = { upstream: [] }
    assert.equal(gate.blocked.value, false)
  } finally { scope.stop() }
})

test('REV-026 SCAP targets require a matching package decision and explain exclusions', () => {
  const pkg = { id: 'pkg-1', os_type: 1, os_version_pattern: '(?i:ubuntu) 24[.]04.*' }
  const hosts = [
    { package_id: pkg.id, applicable: true, agent_id: 'u24', hostname: 'SCAP ready', os_type: 1, os_version: 'Ubuntu 24.04 LTS', state: 'ready' },
    { package_id: pkg.id, applicable: false, inapplicable_reason: 'os_version_mismatch', agent_id: 'u22', hostname: 'SCAP 22', os_type: 1, os_version: 'Ubuntu 22.04 LTS', state: 'ready' },
    { package_id: pkg.id, applicable: false, inapplicable_reason: 'os_version_unknown', agent_id: 'unk', hostname: 'SCAP unknown', os_type: 1, os_version: '', state: 'ready' },
    { agent_id: 'stale', hostname: 'SCAP stale', os_type: 1, os_version: 'Ubuntu 24.04 LTS', state: 'stale' },
    { agent_id: 'win', hostname: 'SCAP windows', os_type: 2, os_version: 'Windows Server 2022', state: 'ready' },
  ]

  const part = partitionScapTargets(hosts, pkg)
  assert.deepEqual(part.selectOptions.map(h => h.agent_id), ['u24', 'u22', 'unk'])
  assert.deepEqual(part.applicableHosts.map(h => h.agent_id), ['u24'])
  assert.equal(part.selectOptions[0].optionLabel, 'SCAP ready · Ubuntu 24.04 LTS')
  assert.equal(part.selectOptions[1].applicable, false)
  assert.match(part.selectOptions[1].optionLabel, /系统版本不匹配/)
  assert.equal(part.selectOptions[2].applicable, false)
  assert.match(part.selectOptions[2].optionLabel, /系统版本未知/)
  assert.equal(evaluateScapTarget(hosts[3], pkg).code, 'stale')
  assert.equal(evaluateScapTarget(hosts[4], pkg).code, 'os_mismatch')

  const summary = scapTargetSummary(pkg, part, 10)
  assert.match(summary, /版本不匹配 1 台/)
  assert.match(summary, /版本未知 1 台/)
  assert.match(summary, /引擎状态已过期 1 台/)

  assert.equal(evaluateScapTarget(hosts[0], { ...pkg, id: 'other' }).code, 'unverified')
  assert.equal(evaluateScapTarget({ ...hosts[0], applicable: undefined }, pkg).applicable, false)
  assert.equal(evaluateScapTarget({ ...hosts[0], applicable: false }, pkg).applicable, false)
})

test('REV-027 weak-password coverage keeps page aligned on pagination failure and marks stale retained rows', async () => {
  const state = createWeakPasswordCoverageState()
  const page1 = { list: [{ agent_id: 'h1', task_no: 'T-1', weak_status: 'complete' }], total: 25 }
  const page2 = { list: [{ agent_id: 'h2', task_no: 'T-2', weak_status: 'partial' }], total: 25 }

  assert.equal(await loadWeakPasswordCoveragePage(state, async p => (p === 1 ? page1 : page2), 1), true)
  assert.equal(state.page, 1)
  assert.equal(state.stale, false)
  state.selected = state.rows[0]

  // Switch to page 2 fails: page stays 1, failedPage records 2, stale is true, dialog closes.
  assert.equal(await loadWeakPasswordCoveragePage(state, async () => { throw new Error('检测覆盖暂不可用') }, 2), false)
  assert.equal(state.page, 1)
  assert.equal(state.failedPage, 2)
  assert.equal(state.stale, true)
  assert.equal(state.loadError, '检测覆盖暂不可用')
  assert.equal(state.selected, null)
  assert.equal(state.rows[0].agent_id, 'h1')
  assert.match(weakPasswordStaleNotice(state), /切换至第 2 页失败.*保持在第 1 页/)

  // Retry page 2 succeeds: page advances to 2, rows update, stale & error clear.
  assert.equal(await loadWeakPasswordCoveragePage(state, async p => (p === 2 ? page2 : page1), state.failedPage), true)
  assert.equal(state.page, 2)
  assert.equal(state.failedPage, null)
  assert.equal(state.stale, false)
  assert.equal(state.loadError, '')
  assert.equal(state.rows[0].agent_id, 'h2')

  // Same-page refresh fails: marks stale explicitly and closes detail.
  state.selected = state.rows[0]
  assert.equal(await loadWeakPasswordCoveragePage(state, async () => { throw new Error('检测覆盖暂不可用') }, 2), false)
  assert.equal(state.page, 2)
  assert.equal(state.stale, true)
  assert.equal(state.selected, null)
  assert.match(weakPasswordStaleNotice(state), /刷新第 2 页失败.*可能已过期/)

  const vue = readFileSync(resolve(webRoot, 'src/components/WeakPasswordCoverage.vue'), 'utf8')
  assert.equal(vue.includes('v-model:current-page'), false)
  assert.equal(vue.includes(':current-page="state.page"'), true)
  assert.equal(vue.includes(':disabled="state.stale"'), true)
})

test('BKL-004 EvidencePanel and Alerts wire process_sample vault on demand without breaking diagnostic payload', () => {
  const evPanel = readFileSync(resolve(webRoot, 'src/components/EvidencePanel.vue'), 'utf8')
  assert.equal(evPanel.includes('value="process_sample"'), true)
  assert.equal(evPanel.includes('fetchEvidenceProcessSamples'), true)
  assert.equal(evPanel.includes("if (form.kind === 'process_sample' && form.agentId) loadProcessSamples()"), true)
  const alertsVue = readFileSync(resolve(webRoot, 'src/views/Alerts.vue'), 'utf8')
  assert.equal(alertsVue.includes('拉取至集中取证库'), true)
  assert.equal(alertsVue.includes("kind: 'process_sample'"), true)
})

test('BKL-043 PlatformHealthPanel surfaces explicit end-to-end latency SLO telemetry and sample boundaries', () => {
  const healthVue = readFileSync(resolve(webRoot, 'src/components/PlatformHealthPanel.vue'), 'utf8')
  assert.equal(healthVue.includes('端到端时延观测'), true)
  assert.equal(healthVue.includes('latencyTelemetry'), true)
  assert.equal(healthVue.includes('insufficient_samples'), true)
  assert.equal(healthVue.includes('样本不足'), true)
  assert.equal(healthVue.includes("'certificates'"), true)
  assert.equal(healthVue.includes('全网资产采集健康度'), true)
  assert.equal(healthVue.includes('assetFreshness'), true)
})
