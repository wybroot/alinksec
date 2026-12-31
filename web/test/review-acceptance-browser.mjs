import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { createReadStream, existsSync, mkdirSync, statSync, writeFileSync } from 'node:fs'
import { dirname, extname, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { chromium, expect } from '@playwright/test'

const web = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const dist = resolve(process.env.ALINKSEC_REVIEW_ACCEPTANCE_DIST || resolve(web, 'dist'))
const output = resolve(process.env.ALINKSEC_REVIEW_ACCEPTANCE_ARTIFACTS || resolve(web, '../.tmp/review-acceptance-browser'))
assert.ok(existsSync(resolve(dist, 'index.html')), 'production web dist is required')
mkdirSync(output, { recursive: true })

const server = createServer((req, res) => {
  let file
  try {
    file = resolve(dist, '.' + decodeURIComponent(new URL(req.url, 'http://localhost').pathname))
  } catch {
    res.writeHead(400)
    res.end()
    return
  }
  if (file !== dist && !file.startsWith(dist + sep)) {
    res.writeHead(403)
    res.end()
    return
  }
  if (!existsSync(file) || !statSync(file).isFile()) {
    file = resolve(dist, 'index.html')
  }
  res.setHeader(
    'Content-Type',
    { '.js': 'text/javascript', '.css': 'text/css', '.html': 'text/html', '.svg': 'image/svg+xml', '.woff2': 'font/woff2' }[extname(file)] ||
      'application/octet-stream',
  )
  createReadStream(file).on('error', () => res.destroy()).pipe(res)
})
await new Promise(done => server.listen(0, '127.0.0.1', done))
const base = `http://127.0.0.1:${server.address().port}`

const checks = []
const screenshots = []
const posts = []
const errors = []
const unexpected = []
const auditQueries = []
let holdCoverage = false, releaseCoverage, failCoverage = false
const coverageQueries = []
let loginSource
let failAudit = false
let failHealth = false
let failEvidence = false, failMatrix = false, failSync = false
let overviewMode = 'initial'
let findingsHost = ''
let releaseAudit

let enrollmentCreates = 0
let enrollmentRevoked = false
let failWeakPwdPage2 = false
let failScapTargets = true
let scapHostStale = false
const scapPackage = {
  id: 'scap-pkg-1', name: 'Ubuntu 24.04 CIS', code: 'CIS-UBUNTU2404', version: '1.0',
  os_type: 1, status: 'published', os_version_pattern: '^(?i:ubuntu) 24[.]04.*$',
}
const scapCandidate = {
  ...scapPackage, id: 'scap-pkg-2', version: '2.0', status: 'approved', revision: 2,
  metadata: { manifest: {}, rules: [] }, reviews: [],
}
const protectActions = [
  {
    cmd_id: 'cmd-kill-100',
    action: 'KILL_PROCESS',
    target: '4321',
    reason: 'manual triage',
    operator: 'admin',
    status: 6,
    result_message: 'timeout waiting for ack',
    late_ack: { stage: 'DONE', message: 'terminated' },
  },
]
let notifyMode = 'ok', failDeliveries = false, releaseDeliveries
const deliveryQueries = []
const deliveries = [
  {
    id: 101,
    alert_no: 'AL-20261219-01',
    delivery_kind: 'alert',
    channel_id: 1,
    channel_name: 'Ops DingTalk',
    provider: 'dingtalk',
    operator: 'system',
    delivery_status: 'delivered',
    http_status: 200,
    provider_code: '0',
    provider_msg: 'ok',
    attempt_count: 1,
    max_attempts: 5,
    updated_at: '2026-12-19 10:00:00',
  },
]
const hostGroups = [{ id: 1, name: '生产区', description: '默认生产分组', host_count: 1 }]
let edgeHostGroup = { id: 1, name: '生产区' }

let browser
try {
  browser = await chromium.launch({
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage', '--single-process', '--no-zygote', '--disable-gpu', '--js-flags=--max-old-space-size=128'],
  })
  const context = await browser.newContext({ viewport: { width: 1440, height: 960 } })
  context.setDefaultTimeout(10000)
  await context.addInitScript(() => {
    localStorage.setItem('alinksec_token', 'review-acceptance-fixture')
    localStorage.setItem('alinksec_user', JSON.stringify({ username: 'admin', role: 'admin' }))
  })

  await context.route('**/api/**', async route => {
    const req = route.request()
    const url = new URL(req.url())
    const path = url.pathname
    const method = req.method()
    const ok = data => route.fulfill({ json: { code: 0, data } })

    // Common / Protect routes (REV-015, REV-017, REV-018)
    if (method === 'GET' && path === '/api/protect/engines') {
      return ok([{ key: 'ransom_decoy', name: '勒索诱饵防护', state: 'effective', summary: '1 台主机已生效' }])
    }
    if (method === 'GET' && path === '/api/protect/blocks') return ok([])
    if (method === 'GET' && path === '/api/protect/rules') {
      return ok([
        { rule_id: 'PR-0010', name: '勒索诱饵防护', type: 'decoy', enabled: true, match: { dirs: ['/opt'] }, actions: ['kill'] },
        { rule_id: 'PR-0001', name: 'EDR 挖矿进程阻断', type: 'process', enabled: true, match: { exe_regex: '(?i)xmrig' }, actions: ['alert', 'kill', 'quarantine'] },
      ])
    }
    if (method === 'GET' && path === '/api/protect/windows-login-status') return ok({ list: [], total: 0 })
    if (method === 'GET' && path === '/api/protect/file-watch-status') {
      return ok({
        items: [
          {
            agent_id: 'agent-edge-1',
            hostname: 'edge-ubuntu-01',
            ip: '192.0.2.11',
            state: 'degraded',
            coverage: { state: 'degraded', issue: 'root_unavailable', watches: 12, uncovered_roots: 2, skipped_dirs: 5, pending: 0, dropped: 0, gaps: 1, last_sweep_at: Date.now() },
          },
        ],
        total: 1,
      })
    }
    if (method === 'GET' && path === '/api/protect/coverage') {
      const state = url.searchParams.get('state')
      coverageQueries.push(state)
      if (holdCoverage) await new Promise(done => { releaseCoverage = done })
      if (failCoverage) return route.fulfill({ json: { code: 500, msg: '防护覆盖读取失败' } })
      const { state: loginState, issue } = loginSource ?? {
        state: 'unavailable',
        issue: state === 'degraded' ? 'auth_log_delivery_blocked' : 'auth_log_unavailable',
      }
      const ready = loginState === 'ready'
      const action = loginState === 'unavailable' ? 'none' : 'alert_only'
      const rule = (rule_id, name, effective_action, state = 'effective', issue = '') =>
        ({ rule_id, name, expected_version: 3, expected_enabled: true, state, effective_action, issue })
      return ok({
        expected_policy_version: 'v12',
        summary: { hosts_total: 1, effective_hosts: ready ? 1 : 0, degraded_hosts: ready ? 0 : 1, outdated_hosts: 0, failed_hosts: 0, offline_hosts: 0 },
        items: [{
          agent_id: 'agent-edge-1', hostname: 'edge-ubuntu-01', ip: '192.0.2.11',
          overall_state: ready ? 'effective' : 'degraded', applied_policy_version: 'v12', expected_policy_version: 'v12',
          policy_apply_state: 'applied', effective_engines: ready ? 4 : 3, applicable_engines: 4,
          engines: [
            { key: 'decoy', name: '勒索防护', state: 'ready' },
            { key: 'process', name: '进程防护', state: 'ready', applied_action: 'kill' },
            { key: 'file_tamper', name: '文件防护', state: 'ready' },
            { key: 'login', name: '登录防护', state: loginState, applied_action: action, applicable: true, effective: ready, issue },
          ],
          rules: [
            rule('PR-0010', '勒索诱饵防护', 'kill_and_isolate'),
            rule('PR-0011', '加密行为分析', 'alert_only'),
            rule('PR-0001', '进程告警', 'alert_only'),
            rule('PR-0002', '进程阻断', 'kill'),
            rule('PR-0005', '文件防护', 'unknown', 'effective', 'rule_action_unreported'),
            rule('PR-0003', 'SSH 登录防护', action, ready ? 'effective' : loginState, issue),
          ],
        }],
        total: 1,
      })
    }

    // Hosts routes (REV-022, BKL-010, BKL-020, BKL-026, BKL-038, BKL-045, Config Integrity)
    if (method === 'GET' && path === '/api/hosts/enroll-tokens/page') {
      if (enrollmentRevoked && url.searchParams.get('availableOnly') === 'true') return ok([])
      return ok([{ id: 42, tokenPrefix: 'ENROLL-ABCDE...', state: enrollmentRevoked ? 'revoked' : 'active',
        note: '模拟机房', group_id: 1, group_name: '生产区', used_count: 1, max_uses: 2, expireAt: Date.now() + 3600000 }])
    }
    if (method === 'POST' && path === '/api/hosts/enroll-token') {
      assert.equal(req.postDataJSON().groupId, 1)
      enrollmentCreates++
      assert.equal(url.searchParams.get('maxUses'), '1')
      assert.equal(url.searchParams.get('validDays'), '1')
      return ok({ token: 'fixture-only-on-create', id: 43, maxUses: 1, expireAt: Date.now() + 86400000 })
    }
    if (method === 'GET' && path === '/api/hosts/enroll-tokens/42/agents') {
      return ok([{ hostname: 'fixture-host', agent_id: 'fixture-42', created_at_ms: Date.now() }])
    }
    if (method === 'POST' && path === '/api/hosts/enroll-tokens/42/reveal') {
      return ok({ token: 'fixture-visible-when-requested' })
    }
    if (method === 'POST' && path === '/api/hosts/enroll-tokens/42/revoke') {
      enrollmentRevoked = true
      return ok({ revoked: true })
    }
    if (method === 'GET' && path === '/api/hosts/groups') return ok(hostGroups)
    if (method === 'POST' && path === '/api/hosts/groups') {
      const body = req.postDataJSON()
      const created = { id: hostGroups.length + 1, name: body.name, description: body.description || '', host_count: 0 }
      hostGroups.push(created)
      posts.push({ path, body })
      return ok(created)
    }
    if (method === 'PUT' && path === '/api/hosts/groups/members') {
      const body = req.postDataJSON()
      assert.deepEqual(body.members, [{ agentId: 'agent-edge-1', groupId: edgeHostGroup.id }])
      const target = hostGroups.find(g => g.id === body.groupId)
      edgeHostGroup = target ? { id: target.id, name: target.name } : { id: null, name: '' }
      hostGroups.forEach(g => { g.host_count = g.id === edgeHostGroup.id ? 1 : 0 })
      posts.push({ path, body })
      return ok(1)
    }
    if (method === 'PUT' && path === '/api/hosts/agent-edge-1/group') {
      const body = req.postDataJSON()
      const target = hostGroups.find(g => g.id === body.groupId) || null
      edgeHostGroup = target ? { id: target.id, name: target.name } : { id: null, name: '' }
      posts.push({ path, body })
      return ok({ agent_id: 'agent-edge-1', group_id: edgeHostGroup.id, group_name: edgeHostGroup.name || null })
    }
    if (method === 'GET' && path === '/api/hosts') {
      if (url.searchParams.get('keyword') === 'paginate-fixture') {
        const second = url.searchParams.get('page') === '2'
        const list = Array.from({ length: second ? 1 : 20 }, (_, i) => {
          const hostname = 'paginate-fixture-' + (second ? 21 : i + 1)
          return { agent_id: hostname, hostname, status: 1, group_id: null }
        })
        return ok({ total: 21, list })
      }
      const group = url.searchParams.get('groupId')
      if (group !== null && Number(group) !== (edgeHostGroup.id ?? 0)) return ok({ total: 0, list: [] })
      return ok({
        total: 1,
        list: [
          {
            agent_id: 'agent-edge-1',
            hostname: 'edge-ubuntu-01',
            ip: '192.0.2.11',
            group_id: edgeHostGroup.id,
            group_name: edgeHostGroup.name,
            os_type: 1,
            os_version: 'Ubuntu 24.04',
            arch: 'amd64',
            agent_version: '0.0.4',
            upgrade_contract: 1,
            policy_version: 'v20261219-09',
            virus_db_version: 'sig-20261219',
            process_action_contract: 1,
            isolation_contract: 1,
            status: 1,
            isolation_status: 0,
            last_heartbeat: new Date().toISOString(),
            alert_count: 2,
          },
        ],
      })
    }
    if (method === 'GET' && path === '/api/hosts/agent-edge-1') {
      return ok({
        agent_id: overviewMode === 'mismatch' ? 'wrong-agent' : 'agent-edge-1',
        hardware: { cpuModel: 'Fixture Processor', logicalCpus: 8, physicalCores: 4, memoryBytes: 8 * 2 ** 30, interfaces: [] },
        resources: { receivedAt: Date.now(), memoryUsed: 2 ** 30, traffic: {} },
        hostname: 'edge-ubuntu-01',
        ip: '192.0.2.11',
        group_id: edgeHostGroup.id,
        group_name: edgeHostGroup.name,
        os_type: 1,
        os_version: 'Ubuntu 24.04',
        arch: 'amd64',
        agent_version: '0.0.4',
        policy_version: 'v20261219-09',
        virus_db_version: overviewMode === 'initial' ? 'sig-20261219' : 'sig-new',
        process_action_contract: 1,
        isolation_contract: 1,
        status: 1,
        isolation_status: 0,
        last_heartbeat: new Date().toISOString(),
        collections: [{ category: 'processes', status: 'complete' }],
        latest_signature_update: { cmd_id: 'sig-1', status: 4, message: 'updated', finished_at: '2026-12-19 09:50:00' },
        agent_resource: {
          factor: 4,
          reason: 'cpu_high',
          sampling_ok: true,
          cpu_ready: true,
          cpu_percent_single_core: 19.2,
          rss_bytes: 96 * 1024 * 1024,
          manual_paused: true,
          queue_stats: { bytes: 2 * 1024 * 1024, bulk_evicted: 3, standard_evicted: 0, critical_evicted: 0, capacity_rejected: 0 },
          workdir_usage: { total_bytes: 48 * 1024 * 1024, hard_limit_bytes: 480 * 1024 * 1024, budget_rejects: 0 },
          quarantine_reconcile: { scanned_objects: 3, active_objects: 1, promoted_active: 1, rolled_back_prepared: 0, review_required: 1, corrupt_meta: 0 },
        },
        config_integrity: {
          file: 'agent.yml',
          path: '/etc/alinksec/agent.yml',
          reason: 'content_changed',
          action: 'trusted_config_in_use',
          shadow: 'blocked',
          observed_at: '2026-12-19 09:55:00',
        },
        recent_protect_actions: protectActions,
      })
    }
    if (method === 'GET' && path === '/api/hosts/agent-edge-1/identity') {
      return ok({ identity_contract: 1, cert_serial: 'AB12CD34', cert_expires_at: '2027-12-19T00:00:00Z' })
    }
    if (method === 'GET' && path === '/api/hosts/agent-edge-1/software') {
      return route.fulfill({ json: { code: 0, data: [] }, headers: { 'X-Total-Count': '0' } })
    }
    if (method === 'GET' && path === '/api/hosts/agent-edge-1/disks') {
      return ok([{ mount: '/data', total_bytes: 1000, used_bytes: 920 }, { mount: '/empty', total_bytes: 2000, used_bytes: null }])
    }
    if (method === 'GET' && ['/api/hosts/agent-edge-1/ports', '/api/hosts/agent-edge-1/accounts', '/api/hosts/agent-edge-1/containers'].includes(path)) {
      return ok([])
    }
    if (method === 'GET' && path === '/api/hosts/agent-edge-1/processes') {
      return ok([{ pid: 4321, name: 'xmrig', username: 'root', exe: '/tmp/xmrig', cmdline: '/tmp/xmrig --threads 4', rss_bytes: 32 * 1024 * 1024, create_time_ms: Date.now() - 60000, updated_at: new Date().toISOString() }])
    }
    if (method === 'GET' && path.startsWith('/api/metrics/')) return ok({ data: { result: [] } })
    if (method === 'GET' && path === '/api/protect/actions') return ok(protectActions)
    if (method === 'POST' && path === '/api/protect/actions') {
      const body = req.postDataJSON()
      posts.push({ path, body })
      protectActions.unshift({
        cmd_id: 'cmd-block-ip-201',
        action: 'BLOCK_IP',
        target: body.target,
        duration_sec: body.durationSec,
        reason: body.reason,
        operator: 'admin',
        status: 1,
        result_message: '',
      })
      return ok({ cmdId: 'cmd-block-ip-201', dispatched: true })
    }

    // System routes (BKL-032, BKL-035, REV-016/BKL-037, REV-024)
    if (method === 'GET' && path === '/api/upgrade/packages') return ok([
      { id: 41, platform: 'linux-amd64', version: '0.0.5', sha256: 'a'.repeat(64) },
      { id: 42, platform: 'linux-arm64', version: '0.0.5', sha256: 'b'.repeat(64) },
    ])
    if (method === 'POST' && path === '/api/upgrade/dispatch') {
      assert.deepEqual(req.postDataJSON(), { packageId: 41, agentIds: ['agent-edge-1'] })
      return ok({ batchId: 'batch-up-01', queued: 1, onlineCount: 1, offlineCount: 0 })
    }
    if (method === 'GET' && path === '/api/upgrade/versions') return ok([{ version: '0.0.4', count: 1, online_count: 1, all_online: true, capable_count: 1 }])
    if (method === 'GET' && path === '/api/upgrade/batches') {
      return ok([
        { batch_id: 'batch-up-01', target_version: '0.0.5', total: 2, done_count: 1, failed_count: 0, pending_count: 1, created_at: '2026-12-19 09:40:00' },
      ])
    }
    if (method === 'GET' && path === '/api/upgrade/batches/batch-up-01') {
      return ok([
        { cmd_id: 'up-1', agent_id: 'agent-edge-1', hostname: 'edge-ubuntu-01', upgrade_outcome: 'succeeded', result_message: 'upgraded to 0.0.5' },
        { cmd_id: 'up-2', agent_id: 'agent-edge-2', hostname: 'edge-offline-02', upgrade_outcome: 'pending_offline', result_message: '' },
      ])
    }
    if (method === 'GET' && path === '/api/audit/health') return ok({ healthy: true, writeFailures: 0, criticalWriteFailures: 0 })
    if (method === 'GET' && path === '/api/audit/logs') {
      const filters = Object.fromEntries(url.searchParams)
      auditQueries.push(filters)
      if (failAudit) {
        failAudit = false
        return route.fulfill({ json: { code: 50000, msg: '审计服务暂不可用' } })
      }
      if (filters.targetId === 'slow') {
        await new Promise(resolve => { releaseAudit = resolve })
      }
      const allRows = [
        {
          id: 1, created_at: '2026-12-19 09:45:00', username: 'admin', method: 'PUT',
          path: '/api/protect/rules/PR-0010', action: 'protect_rule_update',
          target_type: 'rule', target_id: 'PR-0010', command_id: 'batch-sync-77',
          detail_summary: 'policy_version=v12,dispatched=2', business_ok: true,
          critical: true, status: 200, source_ip: '127.0.0.1', cost_ms: 14,
        },
        ...Array.from({ length: 20 }, (_, i) => ({
          id: 2 + i, username: 'operator', method: 'POST', action: 'protect_action',
          target_type: 'agent', target_id: 'agent-edge-1', command_id: 'command-' + i,
          business_ok: false, critical: true, status: 200, error_code: 30001,
        })),
      ]
      const filtered = allRows.filter(r =>
        (!filters.action || r.action === filters.action) &&
        (!filters.targetId || r.target_id === filters.targetId) &&
        (!filters.commandId || r.command_id === filters.commandId) &&
        (!filters.businessOk || String(r.business_ok) === filters.businessOk) &&
        (!filters.critical || String(r.critical) === filters.critical))
      const offset = (Number(filters.page) - 1) * Number(filters.size)
      return ok({ total: filtered.length, list: filtered.slice(offset, offset + Number(filters.size)) })
    }
    if (method === 'GET' && path === '/api/protect/policy-syncs') {
      const params = Object.fromEntries(url.searchParams)
      if (params.cmdId === 'missing') return route.fulfill({ json: { code: 400, msg: '策略同步指令不存在' } })
      if (params.cmdId) assert.deepEqual(params, { cmdId: 'ps-2' })
      else assert.deepEqual(params, { batchId: 'batch-sync-77' })
      return ok({
        batchId: 'batch-sync-77',
        policyVersion: 'v12',
        audit: { id: 1, username: 'admin', action: 'protect_rule_update', target_id: 'PR-0010', command_id: 'batch-sync-77', detail_summary: 'policy_version=v12,dispatched=2' },
        commands: [
          { cmd_id: 'ps-1', batch_id: 'batch-sync-77', agent_id: 'agent-edge-1', hostname: 'edge-ubuntu-01', status: 4, operator: 'admin' },
          { cmd_id: 'ps-2', batch_id: 'batch-sync-77', agent_id: 'agent-edge-2', hostname: 'edge-ubuntu-02', status: 1, operator: 'admin' },
        ],
      })
    }
    if (method === 'GET' && path === '/api/notify/channels') {
      return ok([
        { id: 1, name: 'Ops DingTalk', provider: 'dingtalk', webhook_url: 'https://oapi.dingtalk.com/robot/send?access_token=***', min_severity: 3, enabled: true, delivered_count: 1, retrying_count: 0, rate_limited_count: 0, exhausted_count: 0 },
      ])
    }
    if (method === 'GET' && path === '/api/notify/deliveries') {
      const query = Object.fromEntries(url.searchParams)
      deliveryQueries.push(query)
      if (failDeliveries) return route.fulfill({ json: { code: 500, msg: '投递记录加载失败' } })
      if (query.testId === 'TEST-SLOW') await new Promise(done => { releaseDeliveries = done })
      const list = deliveries.filter(d => (!query.testId || d.alert_no === query.testId) &&
        (!query.channelId || String(d.channel_id) === query.channelId) && (!query.status || d.delivery_status === query.status))
      const summary = {}
      for (const d of deliveries) summary[d.delivery_status] = (summary[d.delivery_status] || 0) + 1
      return ok({ total: list.length, summary, list })
    }
    if (method === 'POST' && path === '/api/notify/channels/1/test') {
      posts.push({ path })
      assert.equal(req.postDataJSON().recipientConfirmed, true)
      if (notifyMode === 'audit') return route.fulfill({ status: 500, json: { code: 500, msg: '关键操作审计写入失败，操作已拒绝' } })
      const testId = 'TEST-E2E-00' + deliveries.length
      const pending = notifyMode === 'pending'
      const deliveryStatus = pending ? 'pending_verification' : 'delivered'
      deliveries.unshift({
        id: 101 + deliveries.length, alert_no: testId, test_id: testId, delivery_kind: 'test',
        channel_id: 1, channel_name: 'Ops DingTalk', provider: 'dingtalk', operator: 'admin',
        delivery_status: deliveryStatus, http_status: pending ? null : 200,
        receipt_code: pending ? 'WEBHOOK_UNAVAILABLE' : '0', attempts: 1, attempted_at: '2026-12-19T10:01:00',
      })
      if (notifyMode === 'lost') return route.abort('failed')
      return ok({ accepted: !pending, verificationRequired: pending, httpStatus: pending ? 0 : 200,
        receiptCode: pending ? 'WEBHOOK_UNAVAILABLE' : '0', testId, deliveryStatus })
    }
    if (method === 'GET' && path === '/api/evidence') return ok([])
    if (method === 'GET' && path === '/api/evidence/targets') {
      return ok([
        { agent_id: 'agent-fresh', hostname: 'fresh-host', os_type: 1, status: 1, evidence_contract: 1, last_heartbeat: new Date().toISOString() },
        { agent_id: 'agent-stale', hostname: 'stale-hb-host', os_type: 1, status: 1, evidence_contract: 1, last_heartbeat: new Date(Date.now() - 180_000).toISOString() },
      ])
    }
    if (method === 'GET' && path === '/api/evidence/targets/agent-fresh/samples') return ok([])
    if (method === 'GET' && path === '/api/evidence/targets/agent-fresh/process-samples') {
      return ok([
        { id: 501, title: 'EDR 挖矿进程命中', capture_id: 'aabbccddeeff00112233445566778899', path: '/tmp/xmrig', sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', size: 51200 },
      ])
    }
    if (method === 'POST' && path === '/api/evidence') {
      const body = req.postDataJSON()
      posts.push({ path, body })
      return ok({ id: '11111111-1111-4111-8111-111111111111', agent_id: body.agentId, kind: body.kind, state: 'pending', reason: body.reason, created_at: Date.now() })
    }
    if (method === 'GET' && path === '/api/ops/health') {
      if (failHealth) return route.fulfill({ json: { code: 500, msg: '巡检暂时不可用' } })
      return ok({
        checkedAt: new Date().toISOString(),
        mode: 'single',
        overall: 'degraded',
        externalWatchdogRequired: true,
        checks: {
          database: { title: '数据库', status: 'ok', summary: '数据库响应正常', reason: 'ok', runbook: '—' },
          backup: { title: '备份', status: 'external', summary: '由外部系统执行', reason: 'external', runbook: '—' },
          certificates: {
            title: 'Agent 身份与证书到期',
            status: 'degraded',
            summary: '已到期 0 台 · 7日内到期 0 台 · 30日内到期 1 台',
            reason: 'agent_cert_expiring_30d',
            runbook: '触发在线换证',
            affectedAgents: [
              { agentId: 'agent-cert-1', hostname: 'cert-expiring-01', ip: '10.0.1.30', state: 'expiring_30d', expiresAt: '2027-01-05T00:00:00Z', pendingRotation: false },
            ],
          },
        },
        optionalEngines: [
          { engine: 'clamav', title: 'ClamAV 病毒引擎', defaultEnabled: false, totalHosts: 2, ready: 1, running: 0, disabled: 1, unavailable: 0, stale: 0, unsupported: 0, offline: 0, deliveryBoundary: '需独立部署 clamd' },
          { engine: 'yara', title: '原生 YARA 规则引擎', defaultEnabled: false, totalHosts: 2, ready: 0, running: 0, disabled: 0, unavailable: 0, stale: 0, unsupported: 2, offline: 0, deliveryBoundary: '需原生构建与审核规则' },
          { engine: 'scap', title: 'SCAP 原生合规解释器', defaultEnabled: false, totalHosts: 2, ready: 1, running: 0, disabled: 0, unavailable: 1, stale: 0, unsupported: 0, offline: 0, deliveryBoundary: '需批准 SCAP 运行时' },
        ],
        latencyTelemetry: [
          { key: 'command_dispatch_to_ack', title: '指令下发→Agent回执', boundary: '起点：服务端向在线通道发出指令；终点：Agent ACK 到达服务端。', targetReferenceMs: 1000, sampleCount: 12, windowSamples: 12, excludedSamples: 1, p50Ms: 120, p95Ms: 240, p99Ms: 480, maxMs: 480, status: 'within_target' },
          { key: 'alert_event_to_ingest', title: '安全事件产生→平台入库', boundary: '起点：Agent event_ts；终点：服务端 t_alert 入库。', targetReferenceMs: 5000, sampleCount: 0, windowSamples: 0, excludedSamples: 0, p50Ms: null, p95Ms: null, p99Ms: null, maxMs: null, status: 'insufficient_samples' },
        ],
        assetFreshness: [
          { category: 'ports', title: '监听端口', onlineHosts: 2, complete: 1, partial: 0, failed: 1, stale: 1, unobserved: 0, queryError: '' },
        ],
        agentRuntimeHealth: {
          status: 'degraded',
          onlineHosts: 2,
          observedHosts: 2,
          backoffHosts: 0,
          manualPausedHosts: 1,
          queuePressureHosts: 0,
          workdirPressureHosts: 0,
          quarantineReviewHosts: 1,
          quarantineCorruptHosts: 0,
          affectedHosts: [
            { agentId: 'agent-rt-1', hostname: 'runtime-warn-01', ip: '10.0.1.31', severity: 'degraded', issues: ['quarantine_review', 'manual_paused'] },
          ],
          queryError: '',
        },
      })
    }
    if (method === 'GET' && path === '/api/ops/health/dispatch') {
      return ok({ config: { batchSize: 200, batchIntervalMs: 5000, maxDispatchesPerSecond: 100, reconnectBurstPerAgent: 10 }, queue: { pendingReady: 0, pendingScheduled: 0, pendingCritical: 0 }, rateLimiter: { throttledTotal: 0 }, recentBatches: [] })
    }
    if (method === 'GET' && path === '/api/ops/retention') {
      return ok({ overallStatus: 'ok', totalExpiredBacklog: 0, maxQuotaPercent: 5, archiveStorageBytes: 0, failedDomains: 0, domains: [], runs: [] })
    }
    if (method === 'GET' && path === '/api/baseline/packages') return ok([])
    if (method === 'GET' && path === '/api/baseline/templates') {
      return ok([{ id: 10, code: 'ALINKSEC-MLPS2-L2-LINUX', name: '等保 2.0 2级 · Linux', os_type: 1, version: '1.0', os_version_pattern: '(?i)^ubuntu 24\\.04.*$', item_count: 25, enabled: true }])
    }
    if (method === 'GET' && path === '/api/baseline/os-matrix') {
      if (failMatrix) return route.fulfill({ json: { code: 500, msg: '矩阵暂时不可用' } })
      return ok({
        published_templates: 1,
        total_hosts: 2,
        covered_hosts: 1,
        uncovered_hosts: 1,
        distro_matrix: [
          { os_type: 1, os_version: 'Ubuntu 24.04.1 LTS', host_count: 1, covered_hosts: 1, uncovered_hosts: 0, enabled_checks: 25, matched_templates: ['ALINKSEC-MLPS2-L2-LINUX'], coverage_status: 'covered' },
          { os_type: 1, os_version: 'Rocky Linux 9.4', host_count: 1, covered_hosts: 0, uncovered_hosts: 1, matched_templates: [], coverage_status: 'uncovered' },
        ],
      })
    }

    // Baseline upstreams routes (REV-025)
    if (method === 'GET' && path === '/api/baseline/upstreams') {
      return ok([
        {
          id: 'upstream-sec',
          name: '官方等保上游',
          configured: true,
          enabled: false,
          sequence: 3,
          last_outcome: 'index_new_sequence_required',
          last_checked: Date.now() - 60_000,
          url: 'https://updates.example.com/index.json',
          keySha256: 'a'.repeat(64),
          scopes: ['ALINKSEC-MLPS2-L2-LINUX'],
        },
      ])
    }
    if (method === 'GET' && path === '/api/baseline/upstreams/upstream-sec') {
      return ok({
        id: 'upstream-sec',
        name: '官方等保上游',
        configured: true,
        enabled: false,
        interval_ms: 3600000,
        revision: 2,
        config_hash: 'new-trust-config-sha256',
        last_outcome: 'index_new_sequence_required',
        receipt: { id: 'rcpt-3', sequence: 3, expires_at: Date.now() + 86_400_000, receipt_config: 'old-trust-config-sha256' },
        releases: [
          {
            id: 'rel-1',
            code: 'ALINKSEC-MLPS2-L2-LINUX',
            version: '2.0',
            kind: 'baseline',
            os_type: 1,
            remote_status: 'active',
            state: 'imported',
            receipt_config: 'old-trust-config-sha256',
            expires_at: Date.now() + 86_400_000,
            first_receipt: 'rcpt-3',
            current_receipt: 'rcpt-3',
            package_id: 'pkg-1',
          },
        ],
        attempts: [],
      })
    }

    // SCAP routes (REV-026)
    if (method === 'GET' && path === '/api/baseline/scap/packages') {
      return ok([scapPackage, scapCandidate])
    }
    if (method === 'GET' && path === '/api/baseline/scap/packages/' + scapCandidate.id) return ok(scapCandidate)
    if (method === 'POST' && path === `/api/baseline/scap/packages/${scapCandidate.id}/decision`) {
      posts.push({ path, body: req.postDataJSON() })
      return ok({ ...scapCandidate, revision: 3, last_test_task: 'scap-test-1' })
    }
    if (method === 'GET' && path === '/api/baseline/scap/targets') {
      const packageId = url.searchParams.get('packageId')
      const hosts = [
        { agent_id: 'agent-u24', hostname: 'scap-u24-ready', os_type: 1, os_version: 'Ubuntu 24.04.1 LTS', state: scapHostStale ? 'stale' : 'ready' },
        { agent_id: 'agent-el9', hostname: 'scap-rocky9-mismatch', os_type: 1, os_version: 'Rocky Linux 9.4', state: 'ready' },
      ]
      if (packageId === null) return ok(hosts)
      if (packageId === scapPackage.id && failScapTargets) {
        return route.fulfill({ status: 503, json: { code: 50300, msg: '适用性查询暂不可用' } })
      }
      return ok(hosts.map(host => {
        const reason = host.state === 'stale' ? 'not_ready' : host.agent_id === 'agent-el9' ? 'os_version_mismatch' : ''
        return { ...host, package_id: packageId, applicable: !reason, inapplicable_reason: reason }
      }))
    }
    if (method === 'POST' && path === '/api/baseline/scap/tasks') {
      posts.push({ path, body: req.postDataJSON() })
      scapHostStale = true
      return route.fulfill({ status: 400, json: { code: 40000, msg: '目标主机的 SCAP 原生引擎尚未就绪' } })
    }
    if (method === 'GET' && path === '/api/baseline/scap/tasks') return ok({ items: [], total: 0 })

    if (method === 'GET' && path === '/api/virus/signature-hosts') {
      if (failSync) return route.fulfill({ json: { code: 500, msg: '同步明细暂时不可用' } })
      const state = url.searchParams.get('state'), page = Number(url.searchParams.get('page'))
      const rows = Array.from({ length: 21 }, (_, i) => ({
        agent_id: 'test-agent-' + i, hostname: 'first-host-' + i, ip: '192.0.2.' + (i + 1),
        virus_db_version: i ? 'older' : '', sync_state: i ? 'different' : 'missing',
        update_status: i === 1 ? 5 : 4, update_busy: i === 1 ? 1 : 0,
      })).filter(row => (state === 'attention' || state === row.sync_state) && row.hostname.includes(url.searchParams.get('keyword')))
      return ok({ total: rows.length, list: rows.slice((page - 1) * 20, page * 20), version: 'sig-20261219', usable: true })
    }
    // Virus routes (BKL-015)
    if (method === 'GET' && path === '/api/virus/stats') {
      return ok({ findings30d: 0, quarantined: 0, todo: 0, realtime: { realtime_enabled: 1, realtime_action: 'quarantine' } })
    }
    if (method === 'GET' && path === '/api/virus/findings') {
      findingsHost = url.searchParams.get('agentId') || ''
      return ok({ list: [], total: 0 })
    }
    if (method === 'GET' && path === '/api/virus/db') {
      return ok([{ db_version: 'sig-20261219', imported_at: '2026-12-19T10:00:00Z', hash_count: 100, rule_count: 12 }])
    }
    if (method === 'GET' && ['/api/virus/clamav-status', '/api/virus/yara-status'].includes(path)) return ok({ items: [], total: 0 })
    if (method === 'GET' && path === '/api/virus/tasks') {
      return ok({
        total: 1,
        list: [
          {
            id: 88,
            task_no: 'VS-20261219-88',
            name: '全盘合规抽检',
            scope: JSON.stringify({ time_limit_sec: 7200, max_files: 100000, max_total_bytes: 21474836480 }),
            mode: 2,
            scan_engine: 'builtin',
            progress: 100,
            findings: 0,
            status: 2,
            total_hosts: 3,
            complete_hosts: 2,
            created_at: '2026-12-19T10:05:00Z',
          },
        ],
      })
    }
    if (method === 'GET' && path === '/api/virus/tasks/88/evidence') {
      if (failEvidence) return route.fulfill({ json: { code: 500, msg: '回执暂时不可用' } })
      return ok([
        { agent_id: 'node-complete', state: 'complete', late: 0, evidence: { files_skipped: 1 } },
        { agent_id: 'node-late', state: 'complete', late: 1, evidence: { files_skipped: 0 } },
        {
          agent_id: 'agent-edge-1',
          state: 'partial',
          late: 0,
          expected_engine_version: 'sig-20261219',
          evidence_sha256: 'b'.repeat(64),
          evidence: {
            scan_engine: 'builtin',
            db_version: 'sig-20261219',
            files_scanned: 42,
            files_skipped: 2,
            files_failed: 0,
            bytes_read: 4194304,
            issues: [
              { path: '/opt/large.bin', code: 'rule_prefix_truncated' },
              { path: '/opt/release.tar.gz', code: 'archive_not_expanded' },
            ],
          },
        },
      ])
    }

    // Libraries / Vendor advisory routes (BKL-019)
    if (method === 'GET' && path === '/api/libraries') {
      return ok({
        storage: 'local',
        managedCveCount: 2,
        matchableCveCount: 1,
        unattributedCveCount: 0,
        signature: { db_version: 'sig-20261219', hash_count: 100, rule_count: 12, size: 4096, imported_at: '2026-12-19T10:00:00Z' },
        governanceSources: [],
        sources: [
          {
            id: 'ubuntu-usn-main',
            type: 'ubuntu-usn',
            enabled: true,
            status: 'success',
            intervalMs: 3600000,
            minIntervalMs: 1800000,
            success_at: '2026-12-19T10:00:00Z',
            nextCheckAt: '2026-12-19T11:00:00Z',
            entry_count: 2,
            nativeAdvisories: { archive_documents: 2, pending_count: 0 },
          },
        ],
      })
    }
    if (method === 'GET' && path === '/api/libraries/sources/ubuntu-usn-main/advisories') {
      return ok({
        total: 2,
        state: {
          archive_documents: 2,
          discovered_count: 2,
          pending_count: 0,
          total_cves: 2,
          mapped_rules: 1,
          metadata_only_documents: 1,
          unmapped_document_ratio: 0.5,
        },
        items: [
          { id: 'adv-1', document_id: 'USN-7001-1', publisher: 'Canonical', current_version: true, vendor_version: '1', cve_count: 1, rule_count: 1 },
          { id: 'adv-2', document_id: 'USN-7002-1', publisher: 'Canonical', current_version: true, vendor_version: '1', cve_count: 1, rule_count: 0 },
        ],
      })
    }

    // Baseline compliance evidence boundary routes (BKL-021)
    if (method === 'GET' && path === '/api/baseline/tasks') return ok({
      total: 1, list: [{ id: 76, name: '历史样例', progress: 100, status: 2, agent_count: 1 }],
    })
    if (method === 'GET' && path === '/api/baseline/tasks/76/summary') return ok({
      taskId: 76, task: { id: 76, name: '历史样例', progress: 100, status: 2 },
      list: [{ hostname: 'history-host', agent_id: 'history', tpl: '历史样例', score: 61 }],
    })
    if (method === 'GET' && path === '/api/baseline/tasks/76/category-stats') return ok([])
    if (method === 'GET' && path === '/api/baseline/latest') {
      return ok({
        taskId: 77,
        list: [
          {
            agent_id: 'agent-edge-1',
            hostname: 'edge-ubuntu-01',
            tpl: '等保 2.0 2级 · Linux',
            score: 85,
            error_count: 0,
            legacy_count: 0,
            c: 0,
            h: 1,
            m: 0,
            l: 0,
            checked_at: '2026-12-19T10:00:00Z',
          },
        ],
      })
    }
    if (method === 'GET' && path === '/api/baseline/tasks/77/category-stats') {
      return ok([{ category: '身份鉴别', total: 10, passed: 9 }])
    }
    if (method === 'GET' && path === '/api/baseline/tasks/77/agents/agent-edge-1/items') {
      return ok([
        {
          item_id: 1,
          code: 'MLPS-AUTH-01',
          template_version: '1.0',
          name: '口令复杂度策略',
          category: '身份鉴别',
          severity: 3,
          passed: true,
          execution_status: 'ok',
          actual: 'minlen=12',
          fixable: false,
        },
      ])
    }
    if (method === 'GET' && path === '/api/baseline/tasks/77/agents/agent-edge-1/compliance') {
      return ok([
        {
          templateId: 10,
          scope: '等保 2.0 第二级 Linux 主机',
          version: '1.0',
          scopeNote: '自动采集结果仅覆盖配置声明，现场与运行态需人工复核。',
          total: 2,
          contentSha256: 'c'.repeat(64),
          counts: { pass: 1, fail: 0, error: 0, pending: 1, not_applicable: 0 },
          evidenceSummary: {
            totalControls: 2,
            automaticControls: 1,
            manualOnlyControls: 1,
            reviewedControls: 1,
            automaticPassedControls: 1,
            automaticFailedControls: 0,
            automaticErrorControls: 0,
          },
          controls: [
            {
              id: '8.1.4.1',
              name: '身份鉴别',
              evidence: '核查 PAM 配置与现场登录策略',
              automaticStatus: 'pass',
              status: 'pass',
              revision: 1,
              checks: [{ name: '口令复杂度', execution_status: 'pass', actual: 'minlen=12', message: '' }],
              history: [],
            },
            {
              id: '8.1.4.2',
              name: '双因素鉴别现场核验',
              evidence: '核验现场运维堡垒机与硬件令牌台账',
              automaticStatus: 'manual',
              status: 'pending',
              revision: 1,
              checks: [],
              history: [],
            },
          ],
        },
      ])
    }

    // Alerts route (BKL-004)
    if (method === 'GET' && path === '/api/alerts') {
      return ok({
        total: 2,
        list: [
          {
            id: 501,
            agent_id: 'agent-edge-1',
            title: 'EDR 挖矿进程命中（样本已捕获）',
            event_type: 'process',
            severity_level: 4,
            status: 0,
            hostname: 'edge-ubuntu-01',
            action_taken: 'killed_and_captured',
            last_time: '2026-12-19 10:02:00',
            detail: JSON.stringify({
              binary_capture: {
                status: 'captured',
                mode: 'non_destructive_copy',
                capture_id: 'aabbccddeeff00112233445566778899',
                process_key: '4321:1734500000123',
                exe_path: '/tmp/xmrig',
                sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
                size_bytes: 51200,
                evidence_key: 'evidence/process-samples/aabbccddeeff00112233445566778899.bin',
              },
            }),
          },
          {
            id: 502,
            agent_id: 'agent-edge-1',
            title: '短命进程命中（捕获失败）',
            event_type: 'process',
            severity_level: 3,
            status: 0,
            hostname: 'edge-ubuntu-01',
            action_taken: 'alert_only',
            last_time: '2026-12-19 10:03:00',
            detail: JSON.stringify({
              binary_capture: {
                status: 'failed',
                mode: 'non_destructive_copy',
                process_key: '9999:exited',
                exe_path: '/tmp/shortlived-miner',
                reason: 'process_exited',
              },
            }),
          },
        ],
      })
    }

    // Vuln / Weak-password routes (REV-027)
    if (method === 'GET' && path === '/api/vuln/stats') return ok({})
    if (method === 'GET' && ['/api/vuln/findings', '/api/vuln/ports', '/api/vuln/tasks'].includes(path)) return ok({ list: [], total: 0 })
    if (method === 'GET' && path === '/api/vuln/weakpwds') return ok({ list: [], total: 0 })
    if (method === 'GET' && path === '/api/vuln/scan-coverage') {
      const p = Number(url.searchParams.get('page') || 1)
      if (p === 2 && failWeakPwdPage2) {
        return route.fulfill({ status: 503, json: { code: 50300, msg: '分页查询服务暂不可用' } })
      }
      return ok({
        total: 25,
        list: [
          {
            id: p === 1 ? 1 : 2,
            agent_id: p === 1 ? 'agent-p1' : 'agent-p2',
            hostname: p === 1 ? 'weakpwd-page1-host' : 'weakpwd-page2-host',
            task_no: p === 1 ? 'WP-1' : 'WP-2',
            weak_status: 'complete',
            state: 'done',
            coverage: { accounts_seen: 4, accounts_checked: 4, accounts_excluded: 0, accounts_unsupported: 0, accounts_failed: 0, dictionary_version: 'builtin-v1', candidates_tested: 400 },
            received_at: '2026-12-19 10:00:00',
          },
        ],
      })
    }

    unexpected.push(`${method} ${path}`)
    return route.fulfill({ status: 500, json: { code: 50000, msg: 'Unexpected request' } })
  })

  const page = await context.newPage()
  page.on('pageerror', e => errors.push(e.message))
  const shot = async name => {
    await page.screenshot({ path: resolve(output, name), animations: 'disabled' })
    screenshots.push(name)
  }

  // Resize the same response. Assert status and action within each rule so swapped actions fail.
  await page.goto(`${base}/protect`)
  const coverage = page.getByTestId('protection-coverage')
  const expectedRules = [
    ['PR-0010', '已生效', '查杀并隔离'],
    ['PR-0011', '已生效', '仅告警'],
    ['PR-0001', '已生效', '仅告警'],
    ['PR-0002', '已生效', '结束进程'],
    ['PR-0005', '已生效', '动作未知', 'Agent 未上报该规则的独立动作'],
    ['PR-0003', '依赖不可用', '无动作', '未检测到可用的 SSH 认证日志源状态'],
  ]
  await coverage.locator('.el-table__expand-icon').click()
  for (const width of [1440, 640, 390]) {
    await page.setViewportSize({ width, height: width === 1440 ? 960 : 844 })
    const desktop = width > 640
    const rows = desktop ? coverage.locator('.rule-expand .el-table__body tr') : coverage.getByTestId('mobile-rule-item')
    await expect(rows).toHaveCount(expectedRules.length)
    for (const [id, state, action, reason] of expectedRules) {
      const row = rows.filter({ hasText: id })
      await expect(row.getByText(state, { exact: true })).toBeVisible()
      await expect(row.getByText(desktop ? action : '有效动作：' + action, { exact: true })).toBeVisible()
      if (reason) await expect(row.getByText(reason, { exact: true })).toBeVisible()
    }
    if (!desktop) {
      assert.ok(await coverage.locator('.table').evaluate(el => el.scrollWidth <= el.clientWidth + 1))
    }
  }
  assert.deepEqual(coverageQueries, ['all'])
  await coverage.getByTestId('mobile-rule-list').scrollIntoViewIfNeeded()
  await shot('protect-mobile-rules.png')
  checks.push('rev-015-017-desktop-640-390-per-rule-actions-and-reasons')

  // A slow refresh must not overwrite the selected filter or its newer response.
  holdCoverage = true
  await coverage.getByRole('button', { name: '刷新覆盖' }).click()
  await expect.poll(() => typeof releaseCoverage).toBe('function')
  holdCoverage = false
  await coverage.locator('.el-select').click()
  await page.getByRole('option', { name: '降级运行', exact: true }).click()
  const loginRule = coverage.getByTestId('mobile-rule-item').filter({ hasText: 'PR-0003' })
  await expect(loginRule).toContainText('认证日志批次交付受阻')
  const oldResult = page.waitForResponse(res => res.url().includes('/api/protect/coverage?') && res.url().includes('state=all'))
  releaseCoverage()
  await (await oldResult).finished()
  await page.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))))
  await expect(loginRule).toContainText('认证日志批次交付受阻')
  failCoverage = true
  await coverage.getByRole('button', { name: '刷新覆盖' }).click()
  await expect(coverage).toContainText('防护覆盖读取失败')
  await expect(coverage.locator('.summary-strip')).toHaveCount(0)
  failCoverage = false
  await coverage.getByRole('button', { name: '重试' }).click()
  await expect(loginRule).toContainText('认证日志批次交付受阻')
  assert.equal(coverageQueries.at(-1), 'degraded')
  await expect(page.getByTestId('file-watch')).toContainText('未覆盖根目录 2')
  await expect(page.getByTestId('file-watch')).toContainText('跳过子目录 5')
  checks.push('rev-015-017-018-bkl-008-mobile-per-rule-coverage-and-file-watch-scope')

  // Refresh the same online host, checking both engine and per-rule presentation.
  await coverage.locator('.el-select').click()
  await page.getByRole('option', { name: '全部状态', exact: true }).click()
  await expect(loginRule).toContainText('未检测到可用的 SSH')
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: width === 390 ? 844 : 960 })
    const desktop = width === 1440
    if (desktop) await coverage.locator('.el-table__expand-icon').click()
    const row = desktop ? coverage.locator('.rule-expand .el-table__body tr').filter({ hasText: 'PR-0003' }) : loginRule
    for (const [state, issue, reason] of [
      ['unavailable', 'auth_log_missing', '均不存在'],
      ['degraded', 'auth_log_unreadable', '读取权限'],
      ['degraded', 'auth_log_partial_delivery_blocked', '部分认证日志源交付受阻'],
      ['unavailable', 'auth_log_delivery_blocked', '认证日志批次交付受阻'],
      ['unavailable', 'auth_log_stalled', '认证日志采集持续停滞'],
      ['degraded', 'auth_log_partial_stalled', '部分认证日志源采集停滞'],
      ['degraded', 'auth_log_cursor_invalid', '目录写权限和磁盘空间'],
      ['ready', '', ''],
    ]) {
      loginSource = { state, issue }
      await coverage.getByRole('button', { name: '刷新覆盖' }).click()
      const label = { unavailable: '依赖不可用', degraded: '降级运行', ready: '已就绪' }[state]
      await expect(coverage.locator('.eng-tags')).toContainText('登录防护' + (desktop ? ' · ' : ': ') + label)
      await expect(row).toContainText(state === 'ready' ? '已生效' : label)
      await expect(row).toContainText(state === 'unavailable' ? '无动作' : '仅告警')
      if (reason) {
        await expect(row).toContainText(reason)
        await expect(coverage.locator('.err-line').filter({ hasText: '登录防护:' })).toContainText(reason)
      } else {
        await expect(coverage).not.toContainText('认证日志')
      }
    }
  }
  loginSource = undefined
  checks.push('rev-018-login-source-degradation-stall-and-recovery')

  // 2. REV-022 / BKL-010 / BKL-020 / BKL-026 / BKL-038 / BKL-045 / Config Integrity: Host groups, drawer & manual IP block
  await page.setViewportSize({ width: 1440, height: 960 })
  await page.goto(`${base}/hosts`)
  await expect(page.locator('.el-table')).toContainText('sig-20261219')
  await expect(page.locator('.el-table')).toContainText('生产区')
  // Vue Router #2644. On affected Windows Edge versions a history write
  // during minimization immediately brings the window back to the front.
  const hiddenWrites = await page.evaluate(() => {
    const writes = []
    const original = History.prototype.replaceState
    const descriptor = Object.getOwnPropertyDescriptor(document, 'visibilityState')
    try {
      History.prototype.replaceState = function (...args) {
        if (document.visibilityState === 'hidden') writes.push('replaceState')
        return original.apply(this, args)
      }
      Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'hidden' })
      document.dispatchEvent(new Event('visibilitychange'))
    } finally {
      History.prototype.replaceState = original
      if (descriptor) Object.defineProperty(document, 'visibilityState', descriptor)
      else delete document.visibilityState
      document.dispatchEvent(new Event('visibilitychange'))
    }
    return writes
  })
  assert.deepEqual(hiddenWrites, [], 'hiding the console must not rewrite history')
  checks.push('minimize-without-history-write')
  const installer = page.getByRole('dialog', { name: '安装 Agent' })
  for (let attempt = 0; attempt < 2; attempt++) {
    await page.getByRole('button', { name: '+ 安装 Agent' }).click()
    await expect(installer).toContainText('安装包暂不可用')
    assert.equal(enrollmentCreates, 0)
    await expect(installer).toContainText('临时单机安装')
    await expect(installer.getByRole('button', { name: '创建注册码' })).toHaveCount(0)
    await installer.locator('.el-dialog__headerbtn').click()
    await expect(installer).toBeHidden()
  }
  await expect(page.getByText('fixture-only-on-create')).toHaveCount(0)
  await page.getByRole('button', { name: '注册码管理' }).click()
  const manager = page.getByRole('dialog', { name: '注册码管理' })
  await expect(manager).toContainText('模拟机房')
  await expect(manager.getByRole('row').filter({ hasText: '模拟机房' })).toContainText('可复用')
  await manager.getByRole('button', { name: '新建注册码' }).click()
  const newCode = page.getByRole('dialog', { name: '新建注册码' })
  await expect(manager).toContainText('生产区')
  await newCode.locator('.el-select').click()
  await page.getByRole('option', { name: '生产区', exact: true }).click()
  await newCode.getByRole('button', { name: '创建注册码' }).click()
  await expect(manager).toContainText('fixture-only-on-create')
  assert.equal(enrollmentCreates, 1)
  await manager.getByRole('button', { name: '隐藏', exact: true }).click()
  await manager.getByRole('button', { name: '查看', exact: true }).click()
  await expect(manager).toContainText('fixture-visible-when-requested')
  await manager.getByRole('button', { name: '隐藏', exact: true }).click()
  await expect(manager).not.toContainText('fixture-visible-when-requested')
  await manager.getByRole('button', { name: '关联主机 (1)' }).click()
  const linked = page.getByRole('dialog', { name: '关联主机 · #42' })
  await expect(linked).toContainText('fixture-host')
  await linked.locator('.el-dialog__headerbtn').click()
  await manager.getByRole('button', { name: '吊销', exact: true }).click()
  await page.getByRole('button', { name: '确认吊销' }).click()
  await expect(manager).not.toContainText('模拟机房')
  await manager.getByText('全部记录', { exact: true }).click()
  await expect(manager).toContainText('已吊销')
  await expect(manager.getByRole('button', { name: '复制注册码' })).toHaveCount(0)
  await manager.locator('.el-dialog__headerbtn').click()
  await expect(manager).toBeHidden()
  checks.push('rev-028-explicit-enrollment-creation-and-revocation')
  await page.getByRole('button', { name: '管理分组', exact: true }).click()
  const grpDlg = page.getByRole('dialog', { name: '主机分组管理' })
  await grpDlg.getByPlaceholder('分组名称（如：核心生产区）').fill('核心业务区')
  await grpDlg.getByRole('button', { name: '新建分组', exact: true }).click()
  await expect(grpDlg).toContainText('核心业务区')
  const core = grpDlg.getByRole('row').filter({ hasText: '核心业务区' })
  await core.getByRole('button', { name: '添加主机' }).click()
  const add = page.getByRole('dialog', { name: '添加主机 · 核心业务区' })
  await add.getByRole('checkbox', { name: '选择本页主机' }).locator('..').click()
  await expect(add).toContainText('「生产区」 1 台')
  await add.getByRole('button', { name: /确认添加/ }).click()
  await expect(add).toBeHidden()
  assert.equal(edgeHostGroup.name, '核心业务区')
  await core.getByRole('button', { name: '管理成员' }).click()
  const members = page.getByRole('dialog', { name: '管理成员 · 核心业务区' })
  await members.getByRole('checkbox', { name: /选择主机 edge/ }).locator('..').click()
  await members.getByRole('button', { name: /确认移出/ }).click()
  await expect(members).toBeHidden()
  assert.equal(edgeHostGroup.id, null)
  await grpDlg.locator('.el-dialog__headerbtn').click()
  await expect(grpDlg).toBeHidden()
  await page.getByRole('checkbox', { name: /选择主机 edge/ }).locator('..').click()
  await page.getByRole('button', { name: '批量分组' }).click()
  const move = page.getByRole('dialog', { name: '批量分组' })
  await expect(move.getByRole('button', { name: /确认调整/ })).toBeDisabled()
  await move.locator('.el-select').click()
  await page.getByRole('option', { name: '生产区', exact: true }).click()
  await move.getByRole('button', { name: /确认调整/ }).click()
  await expect(move).toBeHidden()
  assert.equal(edgeHostGroup.id, 1)
  await expect(page.locator('.el-table')).toContainText('生产区')
  checks.push('bkl-038-add-remove-move-host-and-select-enrollment-group')
  const searchHosts = page.getByPlaceholder('主机名 / IP 搜索')
  await searchHosts.fill('paginate-fixture')
  await page.getByRole('checkbox', { name: '选择主机 paginate-fixture-1', exact: true }).locator('..').click()
  await page.locator('.el-pagination .btn-next').click()
  await page.getByRole('checkbox', { name: '选择主机 paginate-fixture-21', exact: true }).locator('..').click()
  await page.getByRole('button', { name: '批量分组' }).click()
  await expect(move).toContainText('已选 2 台')
  await expect(move).toContainText('paginate-fixture-21')
  await expect(move).toContainText('paginate-fixture-1')
  await move.getByRole('button', { name: '取消' }).click()
  await expect(move).toBeHidden()
  await page.getByRole('button', { name: '清空选择' }).click()
  await expect(page.getByRole('button', { name: '批量分组' })).toHaveCount(0)
  await searchHosts.fill('')
  await expect(page.locator('.el-table')).toContainText('edge-ubuntu-01')
  checks.push('bkl-038-cross-page-selection-and-clear')
  await page.getByRole('button', { name: '详情', exact: true }).first().click()
  const drawer = page.locator('.el-drawer')
  await expect(drawer).toContainText('v20261219-09')
  await expect(drawer).not.toContainText('v20260820')
  await expect(drawer).toContainText('人工暂停采集')
  await expect(drawer).toContainText('离线队列 2.0 MiB（淘汰 3 / 拒收 0）')
  await expect(drawer).toContainText('工作目录 48.0 MiB / 480.0 MiB')
  await expect(drawer).toContainText('隔离对账待人工复核 1 / 损坏元数据 0')
  await expect(drawer).toContainText('副本恢复受阻')
  await expect(drawer).toContainText('本机安全处置指令记录')
  await expect(drawer).toContainText('Fixture Processor')
  await expect(drawer.locator('.peak-disk')).toContainText('/data')
  await expect(drawer.locator('.peak-disk')).toContainText('92%')
  const refreshHost = drawer.getByRole('button', { name: '刷新主机状态' })
  await expect(drawer).toContainText('sig-20261219')
  overviewMode = 'mismatch'
  await refreshHost.click()
  await expect(drawer).toContainText('状态刷新失败')
  await expect(drawer).not.toContainText('sig-new')
  overviewMode = 'current'
  await refreshHost.click()
  await expect(drawer).toContainText('sig-new')
  await expect(drawer).not.toContainText('状态刷新失败')
  await shot('host-hardware.png')
  checks.push('host-mount-peak-and-verified-status-refresh')
  await drawer.getByRole('button', { name: '封禁 IP', exact: true }).click()
  const ipDlg = page.getByRole('dialog', { name: '人工封禁来源 IP' })
  await ipDlg.getByPlaceholder('如：203.0.113.55').fill('127.0.0.1')
  await ipDlg.getByPlaceholder('如：异常扫描源临时封禁，工单 SEC-204').fill('should-block-client-side')
  const postsBefore = posts.length
  await ipDlg.getByRole('button', { name: '下发封禁', exact: true }).click()
  assert.equal(posts.length, postsBefore, 'loopback IP must be rejected client-side before POST')
  await ipDlg.getByPlaceholder('如：203.0.113.55').fill('203.0.113.55')
  await ipDlg.getByPlaceholder('如：异常扫描源临时封禁，工单 SEC-204').fill('E2E-block')
  await ipDlg.getByRole('button', { name: '下发封禁', exact: true }).click()
  await expect(ipDlg).toHaveCount(0)
  assert.equal(posts.at(-1).path, '/api/protect/actions')
  assert.equal(posts.at(-1).body.action, 'block_ip')
  assert.equal(posts.at(-1).body.target, '203.0.113.55')
  await expect(drawer).toContainText('203.0.113.55')
  await shot('hosts-detail-operations.png')
  checks.push('bkl-010-020-026-045-host-detail-manual-pause-config-integrity-and-ip-block')

  await expect(drawer.getByRole('button', { name: '本机更新' })).toBeVisible()
  await drawer.getByRole('button', { name: '查看本机检出' }).click()
  await expect(page).toHaveURL(/virus\?agentId=agent-edge-1/)
  await expect.poll(() => findingsHost).toBe('agent-edge-1')
  await page.getByRole('button', { name: '查看全部主机' }).click()
  await expect.poll(() => findingsHost).toBe('')
  checks.push('host-finding-scope-and-reset')
  // 3. BKL-032 / BKL-035 / REV-016 / REV-024: System tabs (upgrade batches, policy sync audit trace, notify test, evidence 120s clock)
  await page.goto(`${base}/system`)
  await page.getByRole('button', { name: '查看升级批次', exact: true }).click()
  await expect(page.locator('.el-tabs__content')).toContainText('batch-up-01')
  const targetDialog = page.getByRole('dialog', { name: '灰度下发升级' })
  const startUpgrade = platform => page.getByRole('row').filter({ hasText: platform }).getByRole('button', { name: '灰度下发' }).click()
  await startUpgrade('linux-arm64')
  await expect(targetDialog).toContainText('平台不匹配')
  await expect(targetDialog.getByRole('button', { name: /核对目标/ })).toBeDisabled()
  await targetDialog.getByRole('button', { name: '取消' }).click()
  await expect(targetDialog).toBeHidden()
  await startUpgrade('linux-amd64')
  await expect(targetDialog).toContainText('在线 · 可升级')
  await targetDialog.getByRole('row').filter({ hasText: 'edge-ubuntu-01' }).locator('.el-checkbox').click()
  await targetDialog.getByRole('button', { name: /核对目标/ }).click()
  await targetDialog.getByRole('button', { name: '移除' }).click()
  await expect(targetDialog.getByRole('button', { name: /核对目标/ })).toBeDisabled()
  await targetDialog.getByRole('button', { name: '粘贴 Agent ID' }).click()
  const pasteField = targetDialog.getByPlaceholder('完整 Agent ID，用逗号或换行分隔')
  await pasteField.fill('agent-edge-1, agent-edge')
  await targetDialog.getByRole('button', { name: /核验并添加（2 台/ }).click()
  await expect(targetDialog).toContainText('未精确匹配')
  await expect(targetDialog).toContainText('已选 0 台')
  await pasteField.fill('agent-edge-1，agent-edge-1')
  await targetDialog.getByRole('button', { name: /核验并添加（1 台/ }).click()
  await expect(targetDialog).toContainText('已选 1 台')
  await targetDialog.getByRole('button', { name: '清空选择' }).click()
  await targetDialog.locator('thead .el-checkbox').click()
  await targetDialog.getByRole('button', { name: /核对目标/ }).click()
  await expect(targetDialog).toContainText('确认更新以下 1 台主机')
  await shot('system-upgrade-target.png')
  await targetDialog.getByRole('button', { name: /确认下发/ }).click()
  await expect(targetDialog).toBeHidden()
  await expect(page.locator('.el-tabs__content')).toContainText('升级成功')
  checks.push('bkl-032-upgrade-review-remove-confirm-and-result')
  await page.getByRole('tab', { name: '操作审计', exact: true }).click()
  const auditPane = page.getByRole('tabpanel', { name: '操作审计' })
  const auditTarget = auditPane.getByPlaceholder('目标/主机 ID')
  const auditCommand = auditPane.getByPlaceholder('指令/批次 ID')
  const auditReset = auditPane.getByRole('button', { name: '重置', exact: true })
  const auditTotal = auditPane.locator('.audit-total')
  await expect(auditTotal).toContainText('21')
  await auditTarget.fill(' PR-0010 ')
  await auditPane.locator('.btn-next').click()
  await expect(auditPane).toContainText('command-19')
  assert.deepEqual(auditQueries.at(-1), { page: '2', size: '20' })
  await auditCommand.fill(' batch-sync-77 ')
  await auditCommand.press('Enter')
  await expect(auditTotal).toHaveText('共 1 条')
  assert.deepEqual(auditQueries.at(-1), { page: '1', size: '20', targetId: 'PR-0010', commandId: 'batch-sync-77' })
  await expect(page.locator('.el-message--success')).toHaveCount(0)
  await shot('audit-filters.png')
  await auditCommand.fill('batch-sync-7')
  await auditPane.getByRole('button', { name: '筛选', exact: true }).click()
  await expect(auditPane).toContainText('没有符合条件')
  await auditReset.click()
  await expect(auditTotal).toContainText('21')
  await auditPane.locator('.el-select').first().click()
  await page.getByRole('option', { name: /下发防护处置/ }).click()
  await auditPane.locator('.el-select').last().click()
  await page.getByRole('option', { name: '失败', exact: true }).click()
  await auditPane.locator('.el-checkbox').click()
  await auditPane.getByRole('button', { name: '筛选', exact: true }).click()
  await expect(auditTotal).toContainText('20')
  assert.deepEqual(auditQueries.at(-1), { page: '1', size: '20', action: 'protect_action', businessOk: 'false', critical: 'true' })
  failAudit = true
  await auditReset.click()
  await expect(auditPane).toContainText('审计服务暂不可用')
  await expect(auditPane).not.toContainText('command-1')
  await auditPane.getByRole('button', { name: '重试查询' }).click()
  await expect(auditTotal).toContainText('21')
  await auditTarget.fill('slow')
  await auditTarget.press('Enter')
  await expect.poll(() => typeof releaseAudit).toBe('function')
  await auditTarget.fill('PR-0010')
  await auditTarget.press('Enter')
  await expect(auditTotal).toHaveText('共 1 条')
  const lateAudit = page.waitForResponse(r => r.url().includes('targetId=slow'))
  releaseAudit()
  await (await lateAudit).finished()
  await page.setViewportSize({ width: 390, height: 844 })
  await expect(auditPane.getByRole('button', { name: '筛选', exact: true })).toBeInViewport()
  const auditCard = auditPane.locator('.audit-card')
  await expect(auditCard).toContainText('成功 (200)')
  await expect(auditCard).toContainText('batch-sync-77')
  await expect(auditCard.getByRole('button', { name: '查看同步批次' })).toBeInViewport()
  await shot('audit-mobile.png')
  await auditCard.getByRole('button', { name: '查看同步批次' }).click()
  const mobileTrace = page.getByRole('dialog', { name: '规则变更策略同步批次' })
  await expect(mobileTrace.locator('.audit-card')).toHaveCount(2)
  await mobileTrace.locator('.el-dialog__headerbtn').click()
  await expect(mobileTrace).toBeHidden()
  await page.setViewportSize({ width: 1440, height: 960 })
  await expect(auditTotal).toHaveText('共 1 条')
  await page.getByRole('button', { name: '查看同步批次', exact: true }).click()
  const syncDlg = page.getByRole('dialog', { name: '规则变更策略同步批次' })
  await expect(syncDlg).toContainText('batch-sync-77')
  await expect(syncDlg).toContainText('v12')
  await expect(syncDlg).toContainText('edge-ubuntu-01')
  await expect(syncDlg).toContainText('edge-ubuntu-02')
  await shot('system-audit-sync-batch.png')
  await syncDlg.locator('.el-dialog__headerbtn').click()
  await expect(syncDlg).toBeHidden()
  await auditPane.getByRole('button', { name: '反查策略指令' }).click()
  const cmd = syncDlg.getByPlaceholder('单台主机的策略同步指令 ID')
  await cmd.fill(' ps-2 ')
  await cmd.press('Enter')
  await expect(syncDlg).toContainText('batch-sync-77')
  await expect(syncDlg.getByRole('row').filter({ hasText: 'ps-2' })).toContainText('命中')
  await cmd.fill('missing')
  await syncDlg.getByRole('button', { name: '反查批次' }).click()
  await expect(syncDlg).toContainText('策略同步指令不存在')
  await expect(syncDlg).not.toContainText('batch-sync-77')
  await syncDlg.locator('.el-dialog__headerbtn').click()
  checks.push('bkl-032-and-bkl-035-upgrade-batches-and-audit-policy-sync-trace')
  checks.push('audit-filters-pagination-retry-race-and-reverse-lookup')

  await page.getByRole('tab', { name: '告警通道', exact: true }).click()
  await expect(page.locator('.el-tabs__content')).toContainText('AL-20261219-01')
  const deliveryTable = page.getByTestId('delivery-table')
  const feedback = page.getByTestId('test-feedback')
  const testFilter = page.getByPlaceholder('按测试编号查询 (TEST-...)')
  const sendTest = async mode => {
    notifyMode = mode
    await page.getByRole('button', { name: '测试发送', exact: true }).click()
    await page.getByRole('button', { name: '确认发送', exact: true }).click()
  }
  await sendTest('ok')
  await expect(deliveryTable).toContainText('TEST-E2E-001')
  await expect(deliveryTable).not.toContainText('AL-20261219-01')
  await expect(feedback).toContainText('已送达')
  await expect(testFilter).toHaveValue('TEST-E2E-001')
  assert.equal(deliveryQueries.at(-1).channelId, '1')
  checks.push('rev-016-bkl-037-notify-test-send-and-delivery-receipt-table')

  await testFilter.fill('TEST-SLOW')
  await testFilter.press('Enter')
  await expect.poll(() => typeof releaseDeliveries).toBe('function')
  await sendTest('pending')
  await expect(deliveryTable).toContainText('TEST-E2E-002')
  const delayed = page.waitForResponse(res => res.url().includes('testId=TEST-SLOW'))
  releaseDeliveries()
  await (await delayed).finished()
  await page.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))))
  for (const text of ['TEST-E2E-002', '待核对', 'admin', '2026-12-19 10:01:00', 'WEBHOOK_UNAVAILABLE']) {
    await expect(deliveryTable).toContainText(text)
  }
  await expect(feedback).toContainText('避免重复发送')
  await expect(deliveryTable.getByText('重新投递')).toHaveCount(0)
  await sendTest('audit')
  await expect(feedback).toContainText('关键操作审计写入失败，操作已拒绝')
  await expect(testFilter).toHaveValue('')
  assert.equal(deliveries.length, 3)
  await sendTest('lost')
  await expect(feedback).toContainText('按时间和操作人核对本通道的记录')
  await expect(deliveryTable).toContainText('TEST-E2E-003')
  assert.equal(deliveryQueries.at(-1).channelId, '1')
  assert.equal(deliveryQueries.at(-1).testId, undefined)
  failDeliveries = true
  await testFilter.fill('TEST-E2E-002')
  await testFilter.press('Enter')
  await expect(page.getByText('投递记录加载失败', { exact: true })).toBeVisible()
  await expect(deliveryTable).toHaveCount(0)
  failDeliveries = false
  await testFilter.press('Enter')
  await expect(deliveryTable).toContainText('TEST-E2E-002')
  await expect(deliveryTable).not.toContainText('TEST-E2E-003')
  await page.getByRole('button', { name: '全部记录', exact: true }).click()
  await expect(deliveryTable).toContainText('AL-20261219-01')
  assert.equal(posts.filter(p => p.path === '/api/notify/channels/1/test').length, 4)
  checks.push('rev-016-pending-audit-failure-lost-response-and-filter-recovery')

  await page.getByRole('tab', { name: '集中取证', exact: true }).click()
  const evPanel = page.locator('.evidence-panel')
  await evPanel.locator('.el-select').nth(0).click()
  await expect(page.getByRole('option', { name: /fresh-host/ })).toBeVisible()
  await expect(page.getByRole('option', { name: /stale-hb-host/ })).toHaveAttribute('aria-disabled', 'true')
  await page.getByRole('option', { name: /fresh-host/ }).click()
  await evPanel.locator('.el-select').nth(1).click()
  await page.getByRole('option', { name: '进程捕获样本', exact: true }).click()
  await evPanel.locator('.el-select').nth(2).click()
  await expect(page.getByRole('option', { name: /\/tmp\/xmrig/ })).toBeVisible()
  await page.keyboard.press('Escape')
  checks.push('rev-024-and-bkl-004-evidence-target-120s-clock-and-process-sample-picker')

  await page.getByRole('tab', { name: '平台健康', exact: true }).click()
  const healthPane = page.getByRole('tabpanel', { name: '平台健康' })
  await expect(healthPane).toContainText('可选引擎就绪矩阵')
  await healthPane.getByRole('button', { name: /需关注/ }).click()
  await expect(healthPane).not.toContainText('数据库响应正常')
  await expect(healthPane).toContainText('触发在线换证')
  await healthPane.getByRole('button', { name: /全部检查/ }).click()
  await expect(healthPane).toContainText('数据库响应正常')
  failHealth = true
  await healthPane.getByRole('button', { name: '刷新状态', exact: true }).click()
  await expect(healthPane).toContainText('以下为上次成功读取的快照')
  await expect(healthPane).not.toContainText('平台存在降级项')
  failHealth = false
  await healthPane.getByRole('button', { name: '刷新状态', exact: true }).click()
  await expect(healthPane).toContainText('平台存在降级项')
  await page.setViewportSize({ width: 390, height: 844 })
  await expect(healthPane.locator('.check-cards article')).toHaveCount(3)
  await shot('health-mobile.png')
  await page.setViewportSize({ width: 1440, height: 960 })
  await expect(healthPane.locator('.check-cards')).toHaveCount(0)
  checks.push('platform-component-filter-stale-and-retry')
  await expect(healthPane).toContainText('ClamAV 病毒引擎')
  await expect(healthPane).toContainText('原生 YARA 规则引擎')
  await expect(healthPane).toContainText('端到端时延观测')
  await expect(healthPane).toContainText('指令下发→Agent回执')
  await expect(healthPane).toContainText('120 / 240 / 480')
  await expect(healthPane).toContainText('样本不足')
  await expect(healthPane).toContainText('Agent 身份与证书到期')
  await expect(healthPane).toContainText('全网资产采集健康度')
  await expect(healthPane).toContainText('监听端口')
  await expect(healthPane).toContainText('Agent 运行态、本地队列与隔离对账健康')
  await expect(healthPane).toContainText('隔离待复核 1')
  await expect(healthPane).toContainText('cert-expiring-01')
  await expect(healthPane).toContainText('30日内到期')
  await expect(healthPane).toContainText('runtime-warn-01')
  await expect(healthPane).toContainText('隔离待人工复核')
  await healthPane.getByRole('button', { name: '定位主机', exact: true }).first().click()
  await expect(page).toHaveURL(/\/hosts\?keyword=cert-expiring-01/)
  await expect(page.getByPlaceholder('主机名 / IP 搜索')).toHaveValue('cert-expiring-01')
  checks.push('bkl-013-017-031-043-048-platform-health-engines-latency-certs-assets-agent-runtime-and-host-jump')

  // 4. BKL-004 / BKL-038: Alerts keyword/eventType filter, process binary capture dialogs + central vault pull
  await page.goto(`${base}/alerts?agentId=agent-edge-1`)
  await expect(page.locator('.panel')).toContainText('仅看主机：agent-edge-1')
  await page.getByPlaceholder('搜索标题 / 主机 / 告警编号').fill('xmrig')
  await page.getByRole('button', { name: '查询', exact: true }).click()
  await page.getByRole('button', { name: '查看样本捕获', exact: true }).click()
  const capDlg = page.getByRole('dialog', { name: '进程二进制样本捕获证据' })
  await expect(capDlg).toContainText('已捕获（非破坏性副本）')
  await expect(capDlg).toContainText('aabbccddeeff00112233445566778899')
  await expect(capDlg.getByRole('button', { name: '拉取至集中取证库', exact: true })).toBeVisible()
  await shot('alerts-binary-capture.png')
  await capDlg.getByRole('button', { name: '拉取至集中取证库', exact: true }).click()
  await page.getByRole('button', { name: '发起拉取', exact: true }).click()
  await expect.poll(() => posts.at(-1)?.path).toBe('/api/evidence')
  assert.equal(posts.at(-1).body.kind, 'process_sample')
  assert.equal(posts.at(-1).body.alertId, 501)
  await capDlg.locator('.el-dialog__headerbtn').click()
  await page.getByRole('button', { name: '样本捕获失败', exact: true }).click()
  await expect(capDlg).toContainText('捕获失败（未宣称成功）')
  await expect(capDlg).toContainText('process_exited')
  await capDlg.locator('.el-dialog__headerbtn').click()
  checks.push('bkl-004-process-binary-capture-captured-and-failed-evidence-dialogs')

  // 5. REV-027: Weak-password controlled pagination failure retains page and disables stale detail
  await page.goto(`${base}/vuln`)
  await page.getByRole('tab', { name: '弱口令', exact: true }).click()
  const weakPane = page.getByRole('tabpanel', { name: '弱口令' })
  await expect(weakPane.locator('.el-table').first()).toContainText('weakpwd-page1-host')
  failWeakPwdPage2 = true
  await weakPane.locator('.btn-next').first().click()
  await expect(weakPane.getByText('分页查询服务暂不可用')).toBeVisible()
  await expect(weakPane.locator('.el-pager li.is-active').first()).toHaveText('1')
  await expect(weakPane.getByRole('button', { name: '已过期', exact: true }).first()).toBeDisabled()
  failWeakPwdPage2 = false
  await weakPane.getByRole('button', { name: '重试第 2 页', exact: true }).click()
  await expect(weakPane.locator('.el-table').first()).toContainText('weakpwd-page2-host')
  checks.push('rev-027-weak-password-controlled-pagination-failure-and-retry')

  // 6. BKL-022: Baseline templates OS/distro coverage matrix on demand
  await page.goto(`${base}/baseline-templates`)
  await expect(page.getByText('系统与基线标准覆盖矩阵')).toBeVisible()
  await page.getByRole('button', { name: '核查纳管主机系统覆盖', exact: true }).click()
  await expect(page.getByText('Rocky Linux 9.4')).toBeVisible()
  await expect(page.getByText('暂无匹配的已发布模板')).toBeVisible()
  await expect(page.getByText('每台 25 项可核查')).toBeVisible()
  await page.getByText('仅看未匹配系统').click()
  await expect(page.locator('.matrix-row')).toHaveCount(1)
  await page.getByRole('button', { name: '查看同系统目录' }).click()
  const scopedCatalog = page.getByRole('dialog', { name: '随版模板目录' })
  await expect(scopedCatalog.locator('.el-radio-button.is-active')).toHaveText('Linux')
  await scopedCatalog.locator('.el-dialog__headerbtn').click()
  failMatrix = true
  await page.getByRole('button', { name: '核查纳管主机系统覆盖' }).click()
  await expect(page.getByText('矩阵暂时不可用')).toBeVisible()
  await expect(page.locator('.matrix-row')).toHaveCount(0)
  failMatrix = false
  await page.getByRole('button', { name: '核查纳管主机系统覆盖' }).click()
  await expect(page.locator('.matrix-row')).toHaveCount(1)
  await shot('matrix.png')
  checks.push('bkl-022-baseline-os-distro-coverage-matrix')
  await page.getByRole('button', { name: '随版模板目录' }).click()
  const catalog = page.getByRole('dialog', { name: '随版模板目录' })
  await catalog.getByPlaceholder('搜索发行版、模板或标准').fill('CentOS 7')
  await catalog.locator('summary').filter({ hasText: '4 项可核查' }).click()
  await expect(catalog).toContainText('非完整合规基线')
  await expect(catalog.getByText(/ICMP 广播回显忽略参数/)).toBeVisible()
  await expect(catalog.locator('section')).toHaveCount(3)
  await catalog.locator('summary').filter({ hasText: '6 项可核查' }).click()
  await expect(catalog.getByText(/UID 0 账户恰好为 root/)).toBeVisible()
  await expect(catalog.getByText('/etc/shadow 属主和属组为 0，权限上限 0000')).toBeVisible()
  await catalog.locator('summary').filter({ hasText: '3 项可核查' }).click()
  await expect(catalog.getByText('/var/log/wtmp 属主为 0，属组为 utmp，权限上限 0664')).toBeVisible()
  checks.push('baseline-catalog-centos7')

  // 7. REV-025: Baseline upstreams rotated trust config reports 信任配置已变更 instead of 有效
  await page.goto(`${base}/baseline-upstreams`)
  await expect(page.getByText(/来源信任配置（公钥、地址或包范围）已变更并暂停更新/)).toBeVisible()
  const releaseTable = page.locator('.panel .el-table').first()
  await expect(releaseTable).toContainText('信任配置已变更')
  await expect(releaseTable.locator('.el-tag', { hasText: /^有效$/ })).toHaveCount(0)
  await shot('baseline-upstreams-trust-rotated.png')
  checks.push('rev-025-baseline-upstream-rotated-trust-config-status')

  // A package can expire while its review dialog remains open. Exercise the exact deadline.
  const time = Date.now()
  await page.clock.install({ time })
  await page.clock.pauseAt(time + 1000)
  const receipt = { source_id: 'upstream-sec', release_id: 'rel-2', configured: 1, source_config: 'cfg',
    receipt_config: 'cfg', remote_status: 'active', sequence: 3, expires_at: time + 61_000 }
  scapCandidate.upstream = [receipt]
  scapCandidate.testReady = true
  await page.goto(`${base}/scap?package=${scapCandidate.id}`)
  const audit = page.getByRole('dialog', { name: 'SCAP 内容审核' })
  const publish = audit.getByRole('button', { name: '发布内容', exact: true })
  await expect(publish).toBeEnabled()
  await audit.getByPlaceholder('填写审核、测试或发布说明').fill('保留审核意见')
  await page.clock.fastForward(60_000)
  await expect(audit.locator('.provenance .el-tag')).toHaveText('索引已过期')
  await expect(publish).toBeDisabled()
  await expect(audit.getByRole('button', { name: '下发内容测试' })).toBeDisabled()
  await expect(audit.getByRole('button', { name: '撤回内容' })).toBeEnabled()
  receipt.expires_at += 3_600_000
  await page.clock.resume()
  await audit.getByRole('button', { name: '刷新版本' }).click()
  await expect(publish).toBeEnabled()
  await expect(audit.getByPlaceholder('填写审核、测试或发布说明')).toHaveValue('保留审核意见')
  delete scapCandidate.upstream
  delete scapCandidate.testReady
  checks.push('rev-025-scap-expiry-blocks-adoption-and-refresh-restores-it')

  // 8. REV-026: Both pickers use package decisions, including retry and a host going stale.
  await page.goto(`${base}/scap`)
  await page.getByRole('row').filter({ hasText: '已审核待测试发布' }).getByRole('button', { name: '查看' }).click()
  const reviewScap = page.getByRole('dialog', { name: 'SCAP 内容审核' })
  await expect(reviewScap).toContainText('可选适用主机 1 台')
  await reviewScap.locator('.el-select').click()
  await expect(page.getByRole('option', { name: /scap-rocky9-mismatch/ })).toHaveAttribute('aria-disabled', 'true')
  await page.getByRole('option', { name: /scap-u24-ready/ }).click()
  await page.keyboard.press('Escape')
  await reviewScap.getByPlaceholder('填写审核、测试或发布说明').fill('验证候选内容')
  await reviewScap.getByRole('button', { name: '刷新主机' }).click()
  await expect(reviewScap.getByPlaceholder('填写审核、测试或发布说明')).toHaveValue('验证候选内容')
  await reviewScap.getByRole('button', { name: '下发内容测试' }).click()
  await expect(reviewScap.getByRole('button', { name: '查看最近测试' })).toBeVisible()
  assert.deepEqual(posts.at(-1).body, { action: 'test', revision: 2, note: '验证候选内容', agentIds: ['agent-u24'] })
  await reviewScap.locator('.el-dialog__headerbtn').click()
  await page.getByRole('button', { name: '发起标准核查', exact: true }).click()
  const scapDlg = page.getByRole('dialog', { name: '发起标准核查' })
  await scapDlg.locator('.el-select').nth(0).click()
  await page.getByRole('option', { name: /Ubuntu 24\.04 CIS/ }).click()
  const submitScap = scapDlg.getByRole('button', { name: '下发核查' })
  await expect(scapDlg).toContainText('适用性查询暂不可用')
  await expect(submitScap).toBeDisabled()
  failScapTargets = false
  await scapDlg.getByRole('button', { name: '重试加载主机' }).click()
  await expect(scapDlg).toContainText('可选适用主机 1 台')
  await expect(scapDlg).toContainText('已禁选 版本不匹配 1 台')
  await scapDlg.locator('.el-select').nth(1).click()
  const matchedHostOpt = page.getByRole('option', { name: /scap-u24-ready/ })
  const mismatchHostOpt = page.getByRole('option', { name: /scap-rocky9-mismatch/ })
  await expect(matchedHostOpt).toBeVisible()
  await expect(matchedHostOpt).not.toHaveAttribute('aria-disabled', 'true')
  await expect(mismatchHostOpt).toHaveAttribute('aria-disabled', 'true')
  await expect(mismatchHostOpt).toContainText('系统版本不匹配')
  await shot('scap-package-targets.png')
  await matchedHostOpt.click()
  await page.keyboard.press('Escape')
  await scapDlg.getByLabel('任务名称').fill('按内容核查')
  await submitScap.click()
  await expect(scapDlg).toContainText('引擎状态已过期 1 台')
  await expect(submitScap).toBeDisabled()
  await expect(scapDlg.locator('.el-select').nth(1)).not.toContainText('scap-u24-ready')
  assert.deepEqual(posts.at(-1).body, { name: '按内容核查', packageId: scapPackage.id, agentIds: ['agent-u24'] })
  await expect(scapDlg).toContainText('已移除 1 台不再适用的主机')
  scapHostStale = false
  await scapDlg.getByRole('button', { name: '刷新主机' }).click()
  await expect(scapDlg).toContainText('可选适用主机 1 台')
  await expect(scapDlg.getByLabel('任务名称')).toHaveValue('按内容核查')
  await expect(submitScap).toBeDisabled()
  await scapDlg.locator('.el-select').nth(1).click()
  await matchedHostOpt.click()
  await page.keyboard.press('Escape')
  await expect(submitScap).toBeEnabled()
  await scapDlg.locator('.el-dialog__headerbtn').click()
  checks.push('rev-026-scap-os-version-mismatch-host-disabled')

  // 9. BKL-015: Virus scan evidence surfaces archive_not_expanded & rule_prefix_truncated issues
  await page.goto(`${base}/virus`)
  await page.getByRole('button', { name: '同步明细', exact: true }).click()
  const sync = page.getByRole('dialog', { name: '特征库同步明细' })
  await expect(sync.locator('article')).toHaveCount(20)
  await expect(sync.locator('article').first()).toContainText('未报版本')
  await expect(sync.locator('article').first()).toContainText('已完成')
  await expect(sync.locator('article').nth(1)).toContainText('当时已有更新在执行')
  await sync.locator('.btn-next').click()
  await expect(sync.locator('article')).toHaveCount(1)
  await expect(sync).toContainText('first-host-20')
  await sync.getByPlaceholder('主机名、IP 或 Agent ID').fill('first-host-0')
  await sync.getByRole('button', { name: '查询' }).click()
  await expect(sync).toContainText('first-host-0')
  failSync = true
  await sync.getByRole('button', { name: '刷新明细' }).click()
  await expect(sync).toContainText('同步明细暂时不可用')
  await expect(sync.locator('article')).toHaveCount(0)
  failSync = false
  await sync.getByRole('button', { name: '重试' }).click()
  await expect(sync).toContainText('first-host-0')
  await expect(sync.locator('.state')).toHaveText('未报版本')
  await shot('signature-distribution.png')
  await page.setViewportSize({ width: 390, height: 844 })
  await expect(sync.locator('.state')).toBeVisible()
  await expect(sync.locator('article')).toContainText('已完成')
  assert.ok(await sync.locator('.el-dialog').evaluate(el => el.scrollWidth <= el.clientWidth + 1))
  await shot('signature-mobile.png')
  await page.setViewportSize({ width: 1440, height: 960 })
  await sync.locator('.el-dialog__headerbtn').click()
  checks.push('signature-distribution-search-page-and-retry')
  await page.getByRole('tab', { name: '扫描任务', exact: true }).click()
  await page.getByRole('button', { name: '逐主机证据', exact: true }).first().click()
  const evDlg = page.getByRole('dialog', { name: '逐主机扫描证据' })
  await expect(evDlg).toContainText('仅检查文件前 2MiB（尾部未做内置规则匹配）')
  await expect(evDlg).toContainText('压缩归档未展开内部文件（仅检查归档文件本身）')
  await expect(evDlg).toContainText('100,000 个文件 / 20.0 GiB')
  await evDlg.getByText(/仅覆盖受限或证据异常/).click()
  await expect(evDlg.locator('.evidence-item')).toHaveCount(2)
  await expect(evDlg).toContainText('node-complete')
  await expect(evDlg).not.toContainText('node-late')
  await evDlg.getByText(/仅覆盖受限或证据异常/).click()
  await evDlg.getByText('仅未完成或迟到').click()
  await expect(evDlg.locator('.evidence-item')).toHaveCount(2)
  await expect(evDlg).toContainText('node-late')
  await evDlg.getByPlaceholder('按 Agent ID 搜索回执').fill('edge')
  await expect(evDlg.locator('.evidence-item')).toHaveCount(1)
  await shot('virus-evidence.png')
  failEvidence = true
  await evDlg.getByRole('button', { name: '刷新回执' }).click()
  await expect(evDlg).toContainText('回执暂时不可用')
  await expect(evDlg).not.toContainText('此任务没有可复核')
  failEvidence = false
  await evDlg.getByRole('button', { name: '刷新回执' }).click()
  await evDlg.getByRole('button', { name: '查看该主机全部检出' }).click()
  await expect.poll(() => findingsHost).toBe('agent-edge-1')
  await expect(page.getByPlaceholder('完整 Agent ID')).toHaveValue('agent-edge-1')
  checks.push('scan-budget-host-late-evidence-retry-and-pivot')
  checks.push('bkl-015-virus-evidence-archive-and-prefix-truncation-labels')

  // 10. BKL-019: Libraries vendor advisories dialog surfaces metadata-only unmapped ratio & badge
  await page.goto(`${base}/libraries`)
  await page.getByRole('button', { name: '厂商公告', exact: true }).first().click()
  const advDlg = page.getByRole('dialog', { name: 'ubuntu-usn-main · 厂商公告原件' })
  await expect(advDlg).toContainText('仅元数据未映射规则 1 份（50%）')
  await expect(advDlg.locator('.el-tag', { hasText: '仅元数据' })).toBeVisible()
  await advDlg.locator('.el-dialog__headerbtn').click()
  checks.push('bkl-019-vendor-advisory-metadata-only-ratio-and-tag')

  // 11. BKL-021: Baseline compliance dialog separates automated vs manual-only evidence boundary
  await page.goto(`${base}/baseline`)
  await page.getByRole('button', { name: '核查记录' }).click()
  await page.getByRole('button', { name: '查看结果' }).click()
  await expect(page.getByText('history-host')).toBeVisible()
  await page.getByRole('button', { name: '返回最新任务' }).click()
  await expect(page.getByText('history-host')).toHaveCount(0)
  checks.push('baseline-history-and-return')
  await page.getByRole('button', { name: '明细', exact: true }).first().click()
  await page.getByRole('button', { name: '等保条款与证据', exact: true }).click()
  const compDlg = page.getByRole('dialog', { name: '等保条款与证据' })
  await expect(compDlg).toContainText('自动+人工复核 1 条（自动通过 1 · 自动未通过 0 · 执行报错 0）· 纯人工取证 1 条 · 已人工复核 1 / 2 条；配置声明检查不替代运行态与现场证据。')
  await expect(compDlg).toContainText('人工取证')
  await shot('baseline-compliance-evidence-boundary.png')
  checks.push('bkl-021-baseline-compliance-evidence-boundary-summary')

  assert.deepEqual(errors, [])
  assert.deepEqual(unexpected, [])
  writeFileSync(resolve(output, 'result.json'), JSON.stringify({ passed: true, checks, screenshots, errors, unexpected }, null, 2) + '\n')
  console.log('Passed review acceptance browser checks:', checks)
  await context.close()
} finally {
  await browser?.close()
  await new Promise(done => server.close(done))
}
