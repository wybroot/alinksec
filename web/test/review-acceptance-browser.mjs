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

let failWeakPwdPage2 = false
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
      return ok({
        expected_policy_version: 'v12',
        summary: { hosts_total: 1, effective_hosts: 0, degraded_hosts: 1, outdated_hosts: 0, failed_hosts: 0, offline_hosts: 0 },
        items: [
          {
            agent_id: 'agent-edge-1',
            hostname: 'edge-ubuntu-01',
            ip: '192.0.2.11',
            overall_state: 'degraded',
            applied_policy_version: 'v12',
            expected_policy_version: 'v12',
            policy_apply_state: 'applied',
            effective_engines: 2,
            applicable_engines: 3,
            engines: [
              { key: 'ransom_decoy', name: '勒索诱饵', state: 'effective' },
              { key: 'login_guard', name: '登录防护', state: 'degraded', issue: 'auth_log_delivery_blocked' },
            ],
            rules: [
              { rule_id: 'PR-0010', name: '勒索诱饵防护', expected_version: 3, expected_enabled: true, state: 'effective', effective_action: 'kill' },
              { rule_id: 'PR-0011', name: '加密行为分析', expected_version: 2, expected_enabled: true, state: 'effective', effective_action: 'kill_and_isolate' },
              { rule_id: 'PR-0003', name: 'SSH 登录防护', expected_version: 4, expected_enabled: true, state: 'degraded', effective_action: 'alert_only', issue: 'auth_log_delivery_blocked' },
            ],
          },
        ],
        total: 1,
      })
    }

    // Hosts routes (REV-022, BKL-010, BKL-020, BKL-026, BKL-045, Config Integrity)
    if (method === 'GET' && path === '/api/hosts/groups') return ok([{ id: 1, name: '生产区', host_count: 1 }])
    if (method === 'GET' && path === '/api/hosts') {
      return ok({
        total: 1,
        list: [
          {
            agent_id: 'agent-edge-1',
            hostname: 'edge-ubuntu-01',
            ip: '192.0.2.11',
            os_type: 1,
            os_version: 'Ubuntu 24.04',
            arch: 'amd64',
            agent_version: '0.0.4',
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
        agent_id: 'agent-edge-1',
        hostname: 'edge-ubuntu-01',
        ip: '192.0.2.11',
        os_type: 1,
        os_version: 'Ubuntu 24.04',
        arch: 'amd64',
        agent_version: '0.0.4',
        policy_version: 'v20261219-09',
        virus_db_version: 'sig-20261219',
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
    if (method === 'GET' && ['/api/hosts/agent-edge-1/ports', '/api/hosts/agent-edge-1/accounts', '/api/hosts/agent-edge-1/containers', '/api/hosts/agent-edge-1/disks'].includes(path)) {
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
    if (method === 'GET' && path === '/api/upgrade/packages') return ok([])
    if (method === 'GET' && path === '/api/upgrade/versions') return ok([{ agent_version: '0.0.4', count: 1, online_count: 1 }])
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
      return ok({
        total: 1,
        list: [
          {
            id: 1,
            created_at: '2026-12-19 09:45:00',
            username: 'admin',
            method: 'PUT',
            path: '/api/protect/rules/PR-0010',
            action: 'protect_rule_update',
            target_type: 'rule',
            target_id: 'PR-0010',
            command_id: 'batch-sync-77',
            detail_summary: 'policy_version=v12,dispatched=2',
            business_ok: true,
            critical: true,
            status: 200,
            ip: '127.0.0.1',
            cost_ms: 14,
          },
        ],
      })
    }
    if (method === 'GET' && path === '/api/protect/policy-syncs') {
      assert.equal(url.searchParams.get('batchId'), 'batch-sync-77')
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
      return ok({
        total: deliveries.length,
        summary: { delivered: deliveries.length, retrying: 0, rate_limited: 0, exhausted: 0, pending_verification: 0, rejected: 0 },
        list: deliveries,
      })
    }
    if (method === 'POST' && path === '/api/notify/channels/1/test') {
      posts.push({ path })
      deliveries.unshift({
        id: 102,
        alert_no: 'TEST-E2E-001',
        delivery_kind: 'test',
        channel_id: 1,
        channel_name: 'Ops DingTalk',
        provider: 'dingtalk',
        operator: 'admin',
        delivery_status: 'delivered',
        http_status: 200,
        provider_code: '0',
        provider_msg: 'ok',
        attempt_count: 1,
        max_attempts: 1,
        updated_at: '2026-12-19 10:01:00',
      })
      return ok({ accepted: true, httpStatus: 200, receiptCode: '0', testId: 'TEST-E2E-001', deliveryStatus: 'delivered' })
    }
    if (method === 'GET' && path === '/api/evidence') return ok([])
    if (method === 'GET' && path === '/api/evidence/targets') {
      return ok([
        { agent_id: 'agent-fresh', hostname: 'fresh-host', os_type: 1, status: 1, evidence_contract: 1, last_heartbeat: new Date().toISOString() },
        { agent_id: 'agent-stale', hostname: 'stale-hb-host', os_type: 1, status: 1, evidence_contract: 1, last_heartbeat: new Date(Date.now() - 180_000).toISOString() },
      ])
    }
    if (method === 'GET' && path === '/api/ops/health') {
      return ok({
        checkedAt: new Date().toISOString(),
        mode: 'single',
        overall: 'ok',
        externalWatchdogRequired: true,
        checks: {
          database: { title: '数据库', status: 'ok', summary: '正常', reason: 'ok', runbook: '—' },
        },
        optionalEngines: [
          { engine: 'clamav', title: 'ClamAV 病毒引擎', defaultEnabled: false, totalHosts: 2, ready: 1, running: 0, disabled: 1, unavailable: 0, stale: 0, unsupported: 0, offline: 0, deliveryBoundary: '需独立部署 clamd' },
          { engine: 'yara', title: '原生 YARA 规则引擎', defaultEnabled: false, totalHosts: 2, ready: 0, running: 0, disabled: 0, unavailable: 0, stale: 0, unsupported: 2, offline: 0, deliveryBoundary: '需原生构建与审核规则' },
          { engine: 'scap', title: 'SCAP 原生合规解释器', defaultEnabled: false, totalHosts: 2, ready: 1, running: 0, disabled: 0, unavailable: 1, stale: 0, unsupported: 0, offline: 0, deliveryBoundary: '需批准 SCAP 运行时' },
        ],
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
      return ok({
        published_templates: 1,
        total_hosts: 2,
        covered_hosts: 1,
        uncovered_hosts: 1,
        distro_matrix: [
          { os_type: 1, os_version: 'Ubuntu 24.04.1 LTS', host_count: 1, covered_hosts: 1, uncovered_hosts: 0, matched_templates: ['ALINKSEC-MLPS2-L2-LINUX'], coverage_status: 'covered' },
          { os_type: 1, os_version: 'Rocky Linux 9.4', host_count: 1, covered_hosts: 0, uncovered_hosts: 1, matched_templates: [], coverage_status: 'uncovered' },
        ],
      })
    }

    // Alerts route (BKL-004)
    if (method === 'GET' && path === '/api/alerts') {
      return ok({
        total: 2,
        list: [
          {
            id: 501,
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

  // 1. REV-015 / REV-017 / REV-018: Mobile 390x844 per-rule protection coverage cards
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto(`${base}/protect`)
  const mobileRuleList = page.getByTestId('mobile-rule-list')
  await expect(mobileRuleList).toBeVisible()
  await expect(mobileRuleList).toContainText('PR-0010')
  await expect(mobileRuleList).toContainText('PR-0011')
  await expect(mobileRuleList).toContainText('PR-0003')
  await expect(mobileRuleList).toContainText('认证日志批次交付受阻')
  await expect(page.getByTestId('file-watch')).toContainText('未覆盖根目录 2')
  await expect(page.getByTestId('file-watch')).toContainText('跳过子目录 5')
  await shot('protect-mobile-rules.png')
  checks.push('rev-015-017-018-bkl-008-mobile-per-rule-coverage-and-file-watch-scope')

  // 2. REV-022 / BKL-010 / BKL-020 / BKL-026 / BKL-045 / Config Integrity: Host drawer & manual IP block
  await page.setViewportSize({ width: 1440, height: 960 })
  await page.goto(`${base}/hosts`)
  await expect(page.locator('.el-table')).toContainText('sig-20261219')
  await page.getByRole('button', { name: '详情', exact: true }).first().click()
  const drawer = page.locator('.el-drawer')
  await expect(drawer).toContainText('v20261219-09')
  await expect(drawer).not.toContainText('v20260820')
  await expect(drawer).toContainText('人工暂停采集')
  await expect(drawer).toContainText('副本恢复受阻')
  await expect(drawer).toContainText('本机安全处置指令记录')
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

  // 3. BKL-032 / BKL-035 / REV-016 / REV-024: System tabs (upgrade batches, policy sync audit trace, notify test, evidence 120s clock)
  await page.goto(`${base}/system`)
  await page.getByRole('button', { name: '查看升级批次', exact: true }).click()
  await expect(page.locator('.el-tabs__content')).toContainText('batch-up-01')
  await page.getByRole('tab', { name: '操作审计', exact: true }).click()
  await page.getByRole('button', { name: '查看同步批次', exact: true }).click()
  const syncDlg = page.getByRole('dialog', { name: '规则变更策略同步批次' })
  await expect(syncDlg).toContainText('batch-sync-77')
  await expect(syncDlg).toContainText('v12')
  await expect(syncDlg).toContainText('edge-ubuntu-01')
  await expect(syncDlg).toContainText('edge-ubuntu-02')
  await shot('system-audit-sync-batch.png')
  await syncDlg.locator('.el-dialog__headerbtn').click()
  checks.push('bkl-032-and-bkl-035-upgrade-batches-and-audit-policy-sync-trace')

  await page.getByRole('tab', { name: '告警通道', exact: true }).click()
  await expect(page.locator('.el-tabs__content')).toContainText('AL-20261219-01')
  await page.getByRole('button', { name: '测试发送', exact: true }).click()
  await page.getByRole('button', { name: '确认发送', exact: true }).click()
  await expect(page.locator('.el-tabs__content')).toContainText('TEST-E2E-001')
  checks.push('rev-016-bkl-037-notify-test-send-and-delivery-receipt-table')

  await page.getByRole('tab', { name: '集中取证', exact: true }).click()
  const evPanel = page.locator('.evidence-panel')
  await evPanel.locator('.el-select').nth(0).click()
  await expect(page.getByRole('option', { name: /fresh-host/ })).toBeVisible()
  await expect(page.getByRole('option', { name: /stale-hb-host/ })).toHaveAttribute('aria-disabled', 'true')
  await page.keyboard.press('Escape')
  checks.push('rev-024-evidence-target-120s-stale-heartbeat-disabled')

  await page.getByRole('tab', { name: '平台健康', exact: true }).click()
  const healthPane = page.getByRole('tabpanel', { name: '平台健康' })
  await expect(healthPane).toContainText('可选引擎就绪矩阵')
  await expect(healthPane).toContainText('ClamAV 病毒引擎')
  await expect(healthPane).toContainText('原生 YARA 规则引擎')
  checks.push('bkl-013-optional-engines-readiness-matrix')

  // 4. BKL-004: Alerts process binary capture captured vs failed dialogs
  await page.goto(`${base}/alerts`)
  await page.getByRole('button', { name: '查看样本捕获', exact: true }).click()
  const capDlg = page.getByRole('dialog', { name: '进程二进制样本捕获证据' })
  await expect(capDlg).toContainText('已捕获（非破坏性副本）')
  await expect(capDlg).toContainText('aabbccddeeff00112233445566778899')
  await shot('alerts-binary-capture.png')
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
  await expect(page.getByText('无匹配模板（需导入适用候选包）')).toBeVisible()
  checks.push('bkl-022-baseline-os-distro-coverage-matrix')

  assert.deepEqual(errors, [])
  assert.deepEqual(unexpected, [])
  writeFileSync(resolve(output, 'result.json'), JSON.stringify({ passed: true, checks, screenshots, errors, unexpected }, null, 2) + '\n')
  console.log('Passed review acceptance browser checks:', checks)
  await context.close()
} finally {
  await browser?.close()
  await new Promise(done => server.close(done))
}
