import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const webRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')

test('BKL-008 FileWatchStatus surfaces auditable uncovered roots and skipped directories', () => {
  const fileWatch = readFileSync(resolve(webRoot, 'src/components/FileWatchStatus.vue'), 'utf8')
  assert.equal(fileWatch.includes('uncovered_roots'), true)
  assert.equal(fileWatch.includes('skipped_dirs'), true)
  assert.equal(fileWatch.includes('未覆盖根目录'), true)
  assert.equal(fileWatch.includes('跳过子目录'), true)
})

test('BKL-015 Virus view labels prefix-truncated, rule-size-limit, and unexpanded-archive issues', () => {
  const virus = readFileSync(resolve(webRoot, 'src/views/Virus.vue'), 'utf8')
  assert.equal(virus.includes('rule_prefix_truncated'), true)
  assert.equal(virus.includes('rule_size_limit'), true)
  assert.equal(virus.includes('archive_not_expanded'), true)
  assert.equal(virus.includes('压缩归档未展开'), true)
})

test('BKL-019 Libraries view displays metadata-only unmapped vendor advisory ratio', () => {
  const libs = readFileSync(resolve(webRoot, 'src/views/Libraries.vue'), 'utf8')
  assert.equal(libs.includes('metadata_only_documents'), true)
  assert.equal(libs.includes('unmapped_document_ratio'), true)
  assert.equal(libs.includes('仅元数据未映射规则'), true)
  assert.equal(libs.includes('仅元数据'), true)
})

test('BKL-013 PlatformHealthPanel renders optional engines readiness matrix from existing health payload', () => {
  const panel = readFileSync(resolve(webRoot, 'src/components/PlatformHealthPanel.vue'), 'utf8')
  assert.equal(panel.includes('optionalEngines'), true)
  assert.equal(panel.includes('可选引擎就绪矩阵'), true)
  assert.equal(panel.includes('deliveryBoundary'), true)
})

test('BKL-021 BaselineCompliance separates automated config checks from manual/runtime evidence', () => {
  const compliance = readFileSync(resolve(webRoot, 'src/components/BaselineCompliance.vue'), 'utf8')
  assert.equal(compliance.includes('evidenceSummary'), true)
  assert.equal(compliance.includes('automaticControls'), true)
  assert.equal(compliance.includes('manualOnlyControls'), true)
  assert.equal(compliance.includes('配置声明检查不替代运行态与现场证据'), true)
})

test('BKL-022 BaselineTemplates exposes OS/distro coverage matrix on demand without extra mount API calls', () => {
  const templates = readFileSync(resolve(webRoot, 'src/views/BaselineTemplates.vue'), 'utf8')
  const api = readFileSync(resolve(webRoot, 'src/api/index.js'), 'utf8')
  assert.equal(api.includes("'/api/baseline/os-matrix'"), true)
  assert.equal(templates.includes('系统与基线标准覆盖矩阵'), true)
  assert.equal(templates.includes('fetchBaselineOsMatrix'), true)
  assert.equal(templates.includes('loadOsMatrix'), true)
  // Ensure load() on mount only calls fetchBaselinePackages and fetchBaselineTemplates
  const loadBlock = templates.slice(templates.indexOf('async function load()'), templates.indexOf('async function loadOsMatrix()'))
  assert.equal(loadBlock.includes('fetchBaselineOsMatrix'), false)
})
