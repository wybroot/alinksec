<template>
  <section class="panel protection-coverage" data-testid="protection-coverage">
    <div class="heading">
      <div>
        <h4>逐主机策略应用与引擎生效状态</h4>
        <p class="help">
          期望策略版本 <b class="mono">{{ expectedVersion || '—' }}</b> · 离线、应用失败、版本滞后、旧版 Agent 或依赖缺失绝不显示为“已生效”。
        </p>
      </div>
      <div class="controls">
        <el-select v-model="stateFilter" size="small" style="width:130px" @change="onFilterChange">
          <el-option v-for="opt in filterOptions" :key="opt.value" :label="opt.label" :value="opt.value" />
        </el-select>
        <el-button size="small" :loading="loading" @click="refresh">刷新覆盖</el-button>
      </div>
    </div>

    <div class="summary-strip" v-if="summary">
      <span>主机 {{ summary.hosts_total ?? 0 }}</span>
      <span>已生效 {{ summary.effective_hosts ?? 0 }}</span>
      <span>降级 {{ summary.degraded_hosts ?? 0 }}</span>
      <span>滞后 {{ summary.outdated_hosts ?? 0 }}</span>
      <span>失败 {{ summary.failed_hosts ?? 0 }}</span>
      <span>离线 {{ summary.offline_hosts ?? 0 }}</span>
    </div>

    <el-alert v-if="error" :title="error" type="error" :closable="false">
      <el-button size="small" @click="refresh">重试</el-button>
    </el-alert>

    <div v-else class="table" v-loading="loading">
      <div v-if="mobile" class="host-cards">
        <el-empty v-if="!items.length" description="暂无匹配主机" :image-size="48" />
        <article v-for="row in items" :key="row.agent_id" class="host-card">
          <div class="card-heading">
            <b>{{ row.hostname }}</b>
            <el-tag size="small" :type="coverageStateType(row.overall_state)">{{ coverageStateLabel(row.overall_state) }}</el-tag>
          </div>
          <div class="help">{{ row.ip || row.agent_id }}</div>
          <div class="help">
            策略版本：<span class="mono">{{ row.applied_policy_version || '—' }}</span> / <span class="mono">{{ row.expected_policy_version || '—' }}</span>
            · {{ policyApplyLabel(row.policy_apply_state) }}
          </div>
          <div v-if="row.policy_apply_error" class="err-line">{{ row.policy_apply_error }}</div>
          <div class="eng-tags">
            <el-tag
              v-for="eng in row.engines || []"
              :key="eng.key"
              size="small"
              :type="coverageStateType(eng.state)"
              :title="engineTip(eng)"
            >{{ eng.name }}: {{ coverageStateLabel(eng.state) }}</el-tag>
          </div>
          <div v-for="msg in engineIssues(row)" :key="msg" class="err-line">{{ msg }}</div>
          <div v-if="(row.rules || []).length" class="mobile-rules" data-testid="mobile-rule-list">
            <div class="help mobile-rules-title">
              逐规则生效明细（共 {{ row.rules.length }} 条规则，实际有效引擎 {{ row.effective_engines }}/{{ row.applicable_engines }}）
            </div>
            <div v-for="r in row.rules" :key="r.rule_id" class="mobile-rule-item" data-testid="mobile-rule-item">
              <div class="mobile-rule-head">
                <span class="mono">{{ r.rule_id }}</span>
                <span class="mobile-rule-name">{{ r.name }}</span>
                <el-tag size="small" :type="coverageStateType(r.state)">{{ coverageStateLabel(r.state) }}</el-tag>
              </div>
              <div class="help mobile-rule-meta">
                <span>v{{ r.expected_version }} · {{ r.expected_enabled ? '启用' : '停用' }}</span>
                <span>有效动作：{{ effectiveActionLabel(r.effective_action) }}</span>
              </div>
              <div v-if="r.issue" class="err-line">{{ engineIssueLabel(r.issue) }}</div>
            </div>
          </div>
        </article>
      </div>

      <el-table v-else :data="items" empty-text="暂无匹配主机" size="small" row-key="agent_id">
        <el-table-column type="expand">
          <template #default="{ row }">
            <div class="rule-expand">
              <div class="help" style="margin-bottom:6px">
                逐规则生效明细（共 {{ (row.rules || []).length }} 条规则，实际有效引擎 {{ row.effective_engines }}/{{ row.applicable_engines }}）
              </div>
              <el-table :data="row.rules || []" size="small" border>
                <el-table-column prop="rule_id" label="规则 ID" width="110" />
                <el-table-column prop="name" label="规则名称" min-width="150" />
                <el-table-column label="版本" width="80">
                  <template #default="{ row: r }">v{{ r.expected_version }}</template>
                </el-table-column>
                <el-table-column label="期望状态" width="95">
                  <template #default="{ row: r }">{{ r.expected_enabled ? '启用' : '停用' }}</template>
                </el-table-column>
                <el-table-column label="实际状态" width="120">
                  <template #default="{ row: r }">
                    <el-tag size="small" :type="coverageStateType(r.state)">{{ coverageStateLabel(r.state) }}</el-tag>
                  </template>
                </el-table-column>
                <el-table-column label="有效动作" width="120">
                  <template #default="{ row: r }">{{ effectiveActionLabel(r.effective_action) }}</template>
                </el-table-column>
                <el-table-column label="原因" min-width="180">
                  <template #default="{ row: r }">
                    <span class="help">{{ r.issue ? engineIssueLabel(r.issue) : '—' }}</span>
                  </template>
                </el-table-column>
              </el-table>
            </div>
          </template>
        </el-table-column>

        <el-table-column label="主机" min-width="160">
          <template #default="{ row }">
            <div>{{ row.hostname }}</div>
            <div class="help">{{ row.ip || row.agent_id }}</div>
          </template>
        </el-table-column>

        <el-table-column label="整体覆盖" width="120">
          <template #default="{ row }">
            <el-tag size="small" :type="coverageStateType(row.overall_state)">{{ coverageStateLabel(row.overall_state) }}</el-tag>
          </template>
        </el-table-column>

        <el-table-column label="策略版本与下发" min-width="190">
          <template #default="{ row }">
            <div>
              <span class="mono">{{ row.applied_policy_version || '—' }}</span>
              <span class="help"> / {{ row.expected_policy_version || '—' }}</span>
            </div>
            <div class="help">{{ policyApplyLabel(row.policy_apply_state) }}</div>
            <div v-if="row.policy_apply_error" class="err-line">{{ row.policy_apply_error }}</div>
          </template>
        </el-table-column>

        <el-table-column label="各引擎实际生效状态" min-width="360">
          <template #default="{ row }">
            <div class="eng-tags">
              <el-tag
                v-for="eng in row.engines || []"
                :key="eng.key"
                size="small"
                :type="coverageStateType(eng.state)"
                :title="engineTip(eng)"
              >{{ eng.name }} · {{ coverageStateLabel(eng.state) }}</el-tag>
            </div>
            <div v-for="msg in engineIssues(row)" :key="msg" class="err-line">{{ msg }}</div>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <el-pagination
      v-if="total > 20"
      v-model:current-page="page"
      :page-size="20"
      :total="total"
      layout="prev, pager, next"
      @current-change="refresh"
    />
  </section>
</template>

<script setup>
import { onMounted, onUnmounted, ref } from 'vue'
import { fetchProtectionCoverage } from '../api'
import {
  coverageStateLabel,
  coverageStateType,
  effectiveActionLabel,
  engineIssueLabel,
  policyApplyLabel,
} from '../utils/protectionCoverage'

const filterOptions = [
  { value: 'all', label: '全部状态' },
  { value: 'effective', label: '已生效' },
  { value: 'degraded', label: '降级运行' },
  { value: 'outdated', label: '策略滞后' },
  { value: 'failed', label: '应用失败' },
  { value: 'offline', label: '主机离线' },
  { value: 'unsupported', label: 'Agent 不支持' },
  { value: 'stale', label: '状态过期' },
  { value: 'unknown', label: '状态未知' },
]

const items = ref([])
const total = ref(0)
const page = ref(1)
const stateFilter = ref('all')
const expectedVersion = ref('')
const summary = ref(null)
const loading = ref(false)
const error = ref('')
const mobile = ref(false)

const updateViewport = () => { mobile.value = window.matchMedia('(max-width: 640px)').matches }
const engineTip = (eng) => [
  `${eng.name}: ${coverageStateLabel(eng.state)}`,
  `有效动作: ${effectiveActionLabel(eng.applied_action)}`,
  eng.dependency ? `依赖: ${eng.dependency}` : '',
  eng.issue ? `原因: ${engineIssueLabel(eng.issue)}` : '',
].filter(Boolean).join(' | ')
const engineIssues = (row) => (row.engines || [])
  .filter(eng => eng.applicable && (eng.state === 'unavailable' || eng.state === 'degraded') && eng.issue)
  .map(eng => `${eng.name}: ${engineIssueLabel(eng.issue)}`)

async function refresh() {
  if (loading.value) return
  loading.value = true
  error.value = ''
  try {
    const data = await fetchProtectionCoverage(page.value, 20, '', stateFilter.value)
    items.value = data.items || []
    total.value = Number(data.total || 0)
    expectedVersion.value = data.expected_policy_version || ''
    summary.value = data.summary || null
  } catch (e) {
    items.value = []
    total.value = 0
    error.value = e.message || '防护覆盖状态加载失败'
  } finally {
    loading.value = false
  }
}

function onFilterChange() {
  page.value = 1
  refresh()
}

let timer
onMounted(() => {
  updateViewport()
  window.addEventListener('resize', updateViewport)
  refresh()
  timer = setInterval(refresh, 15000)
})
onUnmounted(() => {
  clearInterval(timer)
  window.removeEventListener('resize', updateViewport)
})
</script>

<style scoped>
.protection-coverage { margin-top: 20px; min-width: 0; }
.heading { display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: 10px; }
.controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.help { font-size: 12px; line-height: 1.6; color: #64748b; overflow-wrap: anywhere; }
.summary-strip { display: flex; flex-wrap: wrap; gap: 12px; margin: 8px 0 12px; font-size: 12px; color: #cbd5e1; }
.table { overflow-x: auto; }
.eng-tags { display: flex; flex-wrap: wrap; gap: 6px; }
.err-line { font-size: 12px; color: #f87171; overflow-wrap: anywhere; margin-top: 2px; }
.rule-expand { padding: 8px 12px; }
.host-card { padding: 12px 0; border-bottom: 1px solid #334155; overflow-wrap: anywhere; }
.host-card:last-child { border-bottom: 0; }
.card-heading { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; margin-bottom: 6px; }
.mobile-rules { margin-top: 8px; padding-top: 8px; border-top: 1px dashed #334155; display: flex; flex-direction: column; gap: 6px; }
.mobile-rules-title { margin-bottom: 2px; }
.mobile-rule-item { padding: 6px 8px; border-radius: 6px; background: rgba(15, 23, 42, 0.35); border: 1px solid rgba(148, 163, 184, 0.16); }
.mobile-rule-head { display: flex; align-items: center; flex-wrap: wrap; gap: 6px; font-size: 12px; }
.mobile-rule-name { flex: 1; min-width: 110px; font-weight: 500; }
.mobile-rule-meta { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 6px; margin-top: 2px; }
</style>
