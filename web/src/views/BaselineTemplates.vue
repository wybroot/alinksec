<template>
  <div class="template-page">
    <header class="page-intro">
      <div><h1>基线模板</h1><p>选择适用系统，依次完成导入、审核、测试和发布。</p></div>
      <div class="page-actions">
        <el-button :loading="loading" @click="load">刷新</el-button>
        <el-button @click="$router.push('/baseline')">返回核查</el-button>
        <el-button type="primary" :disabled="busy || loading" @click="catalog = true">随版模板目录</el-button>
      </div>
    </header>
    <BaselineCatalog v-if="catalog" v-model="catalog" :packages="packages" :admin="admin" :busy="busy" @open="open" @import="importFile" />
    <el-alert v-if="loadError" :title="loadError" type="error" :closable="false" />
    <el-alert v-if="legacyRetired" title="旧 Linux 参考模板已停用。历史核查保留；新核查请导入适用候选包，确认检查范围并完成审核、测试和发布。" type="info" :closable="false" />
    <div v-if="admin" class="panel import-panel">
      <label>自定义候选模板包 <input type="file" accept=".json,application/json" @change="file = $event.target.files[0]" /></label>
      <el-button type="primary" :disabled="!file" :loading="busy" @click="importFile(file)">导入候选版本</el-button>
      <p>也可从随版模板目录选择。CentOS 7 基础包只观察 4 项内核参数，不能作为完整等保结论。</p>
    </div>
    <div class="panel"><h3>已发布模板 · 系统覆盖</h3>
      <el-table :data="templates" stripe empty-text="尚无已发布模板，请导入并审核相应系统的模板包">
        <el-table-column prop="name" label="模板" min-width="230" />
        <el-table-column label="系统" width="100"><template #default="{ row }">{{ os(row.os_type) }}</template></el-table-column>
        <el-table-column prop="version" label="版本" width="90" />
        <el-table-column label="适用系统版本" min-width="180"><template #default="{ row }">{{ row.os_version_pattern || '该类型全部版本' }}</template></el-table-column>
        <el-table-column prop="item_count" label="检查项" width="90" />
      </el-table>
    </div>
    <div class="panel">
      <div class="matrix-header">
        <h3>系统与基线标准覆盖矩阵</h3>
        <el-button size="small" :loading="matrixLoading" @click="loadOsMatrix">核查纳管主机系统覆盖</el-button>
      </div>
      <p class="matrix-hint">内置完整 Linux 合规包主要面向 Ubuntu 24.04 LTS，Windows 面向 10/11 与 Server 2019/2022/2025；其他发行版（Debian/RHEL/Rocky/CentOS/UOS/麒麟等）及 CIS 需单独导入候选包并经审核测试，未覆盖系统不计入合规结论。</p>
      <el-alert v-if="matrixError" :title="matrixError" type="error" :closable="false" style="margin-bottom:8px" />
      <template v-if="osMatrix">
        <p class="matrix-hint">已发布模板 {{ osMatrix.published_templates ?? 0 }} · 纳管主机 {{ osMatrix.total_hosts ?? 0 }} · 已覆盖 {{ osMatrix.covered_hosts ?? 0 }} · 未覆盖 {{ osMatrix.uncovered_hosts ?? 0 }}</p>
        <el-table :data="osMatrix.distro_matrix || []" stripe size="small" empty-text="当前暂无纳管主机">
          <el-table-column label="系统" width="100"><template #default="{ row }">{{ os(row.os_type) }}</template></el-table-column>
          <el-table-column prop="os_version" label="主机上报版本" min-width="200" />
          <el-table-column prop="host_count" label="主机数" width="80" />
          <el-table-column label="覆盖状态" width="100"><template #default="{ row }"><el-tag size="small" :type="row.coverage_status === 'covered' ? 'success' : 'warning'">{{ row.coverage_status === 'covered' ? '已覆盖' : '未覆盖' }}</el-tag></template></el-table-column>
          <el-table-column label="匹配已发布模板" min-width="220"><template #default="{ row }">{{ (row.matched_templates || []).join('、') || '无匹配模板（需导入适用候选包）' }}</template></el-table-column>
        </el-table>
      </template>
    </div>
    <div class="panel"><h3>候选与历史版本</h3>
      <el-table :data="packages" empty-text="暂无候选或历史版本" stripe>
        <el-table-column prop="name" label="模板" min-width="220" />
        <el-table-column label="系统" width="100"><template #default="{ row }">{{ os(row.os_type) }}</template></el-table-column>
        <el-table-column prop="version" label="版本" width="100" />
        <el-table-column prop="supported_count" label="可核查" width="85" />
        <el-table-column prop="unsupported_count" label="未支持" width="85" />
        <el-table-column label="状态" width="100"><template #default="{ row }">{{ status(row.status) }}</template></el-table-column>
        <el-table-column label="操作" width="100" fixed="right"><template #default="{ row }"><el-button link type="primary" @click="open(row.id)">查看版本</el-button></template></el-table-column>
      </el-table>
    </div>
    <el-dialog v-model="visible" title="基线模板版本" width="min(960px, calc(100vw - 32px))" class="package-dialog" style="margin-top:3vh" :close-on-click-modal="!busy">
      <div v-loading="detailLoading" style="max-height:calc(80vh - 130px);overflow-y:auto">
        <el-alert v-if="detailError" :title="detailError" type="error" :closable="false" />
        <template v-if="detail">
          <BaselineUpstreamProvenance :entries="detail.upstream" />
          <h3>{{ detail.document.name }} · {{ detail.version }} · {{ status(detail.status) }}</h3>
          <p>{{ os(detail.document.osType) }} · {{ detail.document.product }} · {{ detail.document.osVersionPattern }}</p>
          <p>来源：<a :href="detail.document.source.url" target="_blank" rel="noopener noreferrer">{{ detail.document.source.name }}</a> · {{ detail.document.source.version }}</p>
          <p class="digest">来源 SHA256：{{ detail.document.source.sha256 }}<br />模板内容 SHA256：{{ detail.content_sha256 }}</p>
          <section v-if="detail.complianceCoverage?.total">
            <h4>{{ detail.complianceCoverage.scope }} · 条款覆盖 {{ detail.complianceCoverage.total }}</h4>
            <p>{{ detail.complianceCoverage.scopeNote }}</p>
            <p>含自动证据 {{ detail.complianceCoverage.withAutomaticEvidence }} 条 · 完全人工取证 {{ detail.complianceCoverage.manualOnly }} 条；全部条款均需人工复核证据。</p>
            <el-table :data="detail.complianceCoverage.controls" max-height="300"><el-table-column prop="id" label="条款" width="130" /><el-table-column prop="name" label="核验范围" min-width="180" /><el-table-column label="自动证据" width="90"><template #default="{ row }">{{ row.checkCodes.length }} 项</template></el-table-column><el-table-column prop="evidence" label="人工取证要求" min-width="280" /></el-table>
          </section>
          <p v-if="detail.review_note">审核说明：{{ detail.review_note }}</p><p v-if="detail.publication_note">发布 / 撤回说明：{{ detail.publication_note }}</p>
          <h4>来源与适用范围变更</h4>
          <el-table :data="detail.metadataDiff" max-height="220"><el-table-column prop="field" label="字段" width="140" /><el-table-column label="原版本" min-width="180"><template #default="{ row }"><pre>{{ json(row.before) }}</pre></template></el-table-column><el-table-column label="候选版本" min-width="180"><template #default="{ row }"><pre>{{ json(row.after) }}</pre></template></el-table-column></el-table>
          <h4>相对导入时发布版本的差异（{{ detail.diff.length }}）</h4>
          <el-table :data="detail.diff" max-height="300" empty-text="检查项内容未变化">
            <el-table-column prop="ruleId" label="原始规则编号" min-width="230" />
            <el-table-column label="变更" width="85"><template #default="{ row }">{{ change(row.change) }}</template></el-table-column>
            <el-table-column label="内容" min-width="200"><template #default="{ row }"><details><summary>查看前后内容</summary><pre>原版本：{{ json(row.before) }}
候选版本：{{ json(row.after) }}</pre></details></template></el-table-column>
          </el-table>
          <h4>检查项（{{ detail.document.items.length }}）</h4>
          <el-table :data="detail.document.items" max-height="260">
            <el-table-column prop="name" label="检查项" min-width="180" />
            <el-table-column prop="ruleId" label="原始规则" min-width="180" />
            <el-table-column label="检查定义" min-width="220"><template #default="{ row }"><pre>{{ json(row.check) }}</pre></template></el-table-column>
          </el-table>
          <h4>未支持规则（{{ detail.document.unsupported.length }}，不计入核查得分）</h4>
          <el-table :data="detail.document.unsupported" max-height="220" empty-text="没有标记为未支持的规则"><el-table-column prop="ruleId" label="原始规则" min-width="200" /><el-table-column prop="reason" label="原因" min-width="250" /></el-table>
          <template v-if="detail.testTask"><h4>测试核查 · 任务 {{ detail.testTask.task_no }} · {{ Number(detail.testTask.status) === 2 ? '已完成' : '尚未完整结束' }}</h4>
            <el-alert v-if="Number(detail.testTask.status) === 2 && !detail.testReady" title="测试存在执行异常或无法确认的旧 Agent 结果。请检查原因、更新 Agent 并重新测试后发布。" type="error" :closable="false" />
            <el-table :data="detail.testResults"><el-table-column type="expand"><template #default="{ row }"><el-table :data="row.items"><el-table-column prop="name" label="检查项" min-width="180" /><el-table-column label="结果" width="80"><template #default="{ row: item }">{{ outcome(item) }}</template></el-table-column><el-table-column label="实测值 / 原因" min-width="240"><template #default="{ row: item }"><div>{{ item.actual || '—' }}</div><div v-if="item.message">{{ item.message }}</div></template></el-table-column></el-table></template></el-table-column><el-table-column prop="agent_id" label="测试主机" min-width="180" /><el-table-column prop="passed_count" label="通过" /><el-table-column prop="failed_count" label="未通过" /><el-table-column prop="error_count" label="执行异常" /><el-table-column prop="legacy_count" label="旧结果" /><el-table-column prop="score" label="得分" /></el-table>
          </template>
          <div v-if="admin" class="actions">
            <el-input v-model="note" type="textarea" :rows="2" maxlength="2000" placeholder="审核、发布或撤回说明；发布时请说明测试结果及未通过项" aria-label="审核说明" />
            <div v-if="detail.status === 'candidate'" class="button-row"><el-button :loading="busy" @click="act('reject')">拒绝候选版本</el-button><el-button type="primary" :loading="busy" @click="act('approve')">审核通过</el-button></div>
            <template v-if="detail.status === 'approved'">
              <p>仅向所选测试主机下发核查，不执行修复。</p>
              <el-select v-model="testAgents" multiple filterable placeholder="选择 1 至 10 台适用测试主机" aria-label="测试主机" style="width:100%"><el-option v-for="host in detail.testTargets" :key="host.agent_id" :value="host.agent_id" :label="`${host.hostname} · ${host.os_version || os(host.os_type)}`" /></el-select>
              <div class="button-row"><el-button :disabled="!testAgents.length" :loading="busy" @click="act('test')">下发测试核查</el-button><el-button type="primary" :disabled="!detail.testReady" :loading="busy" @click="act('publish')">发布为可选模板</el-button><el-button type="warning" :loading="busy" @click="act('withdraw')">撤回版本</el-button></div>
            </template>
            <div v-if="detail.status === 'published'" class="button-row"><el-button type="warning" :loading="busy" @click="act('withdraw')">撤回版本</el-button></div>
          </div>
        </template>
      </div>
      <template #footer><el-button :disabled="busy" @click="open(detail.id)" v-if="detail">刷新版本</el-button><el-button :disabled="busy" @click="visible = false">关闭</el-button></template>
    </el-dialog>
  </div>
</template>

<script setup>
import { computed, onMounted, ref, watch } from 'vue'
import { defineAsyncComponent } from 'vue'
const catalog = ref(false)
const BaselineCatalog = defineAsyncComponent(() => import('../components/BaselineCatalog.vue'))
import { useRoute } from 'vue-router'
import BaselineUpstreamProvenance from '../components/BaselineUpstreamProvenance.vue'
const route = useRoute()
import { ElMessage } from 'element-plus'
import { getUser, fetchBaselineTemplates, fetchBaselineOsMatrix, fetchBaselinePackages, fetchBaselinePackage, importBaselinePackage, reviewBaselinePackage, testBaselinePackage, publishBaselinePackage, withdrawBaselinePackage } from '../api'
const admin = computed(() => getUser()?.role === 'admin')
const packages = ref([]), templates = ref([]), loading = ref(false), loadError = ref(''), file = ref(null), busy = ref(false)
const osMatrix = ref(null), matrixLoading = ref(false), matrixError = ref('')
const legacyRetired = ref(false)
const visible = ref(false), detail = ref(null), detailLoading = ref(false), detailError = ref(''), note = ref(''), testAgents = ref([])
const os = (type) => ({ 1: 'Linux', 2: 'Windows' }[Number(type)] || '未知系统')
const status = (value) => ({ candidate: '待审核', approved: '待测试 / 发布', published: '已发布', withdrawn: '已撤回', rejected: '已拒绝' }[value] || value)
const outcome = (item) => item.execution_status === 'error' ? '执行异常' : item.execution_status === 'legacy' ? '旧结果' : item.passed ? '通过' : '不合规'
const change = (value) => ({ added: '新增', changed: '修改', removed: '撤销' }[value] || value)
const json = (value) => value == null ? '无' : JSON.stringify(value, null, 2)
async function load() {
  loading.value = true; loadError.value = ''
  try { const [list, published] = await Promise.all([fetchBaselinePackages(), fetchBaselineTemplates()]); packages.value = list; templates.value = published.filter((t) => t.enabled === true || t.enabled === 1); legacyRetired.value = published.some((t) => t.code === 'DJBH2.0-LINUX' && !(t.enabled === true || t.enabled === 1)) }
  catch (e) { loadError.value = e.message }
  finally { loading.value = false }
}
async function loadOsMatrix() {
  matrixLoading.value = true; matrixError.value = ''
  try { osMatrix.value = await fetchBaselineOsMatrix() }
  catch (e) { matrixError.value = e.message || '系统覆盖矩阵加载失败' }
  finally { matrixLoading.value = false }
}
async function open(id) {
  visible.value = true; detailLoading.value = true; detailError.value = ''; detail.value = null; note.value = ''; testAgents.value = []
  try { detail.value = await fetchBaselinePackage(id) }
  catch (e) { detailError.value = e.message }
  finally { detailLoading.value = false }
}
async function importFile(candidate) {
  if (!candidate || busy.value) return
  busy.value = true
  try { const result = await importBaselinePackage(candidate); await load(); await open(result.id); ElMessage.success('候选模板已导入，等待审核') }
  catch (e) { ElMessage.error(e.message) }
  finally { busy.value = false }
}
async function act(action) {
  if (busy.value) return
  if (action !== 'test' && !note.value.trim()) return ElMessage.warning('请填写说明')
  busy.value = true
  try {
    const id = detail.value.id
    const actions = { approve: () => reviewBaselinePackage(id, true, note.value), reject: () => reviewBaselinePackage(id, false, note.value), test: () => testBaselinePackage(id, testAgents.value), publish: () => publishBaselinePackage(id, note.value), withdraw: () => withdrawBaselinePackage(id, note.value) }
    detail.value = await actions[action](); note.value = ''; testAgents.value = []; await load(); if (osMatrix.value) await loadOsMatrix(); ElMessage.success('版本状态已更新')
  } catch (e) { ElMessage.error(e.message) }
  finally { busy.value = false }
}
onMounted(async () => { await load(); if (typeof route.query.package === 'string') await open(route.query.package) })
watch(() => route.query.package, value => { if (typeof value === 'string') open(value) })
</script>

<style scoped>
.page-header,.matrix-header{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}.page-header h2,.matrix-header h3{margin:0}.page-header p,.import-panel p,.matrix-hint{color:#64748b;font-size:13px}.panel{margin-top:16px}.import-panel{display:flex;gap:12px;align-items:center;flex-wrap:wrap}.import-panel p{width:100%;margin:0}.digest,pre{font-family:monospace;font-size:12px;overflow-wrap:anywhere;white-space:pre-wrap}pre{margin:8px 0;max-height:240px;overflow:auto}.actions{display:grid;gap:12px;margin-top:18px}.button-row{display:flex;gap:8px;flex-wrap:wrap}.button-row .el-button{margin:0}.package-dialog h4{margin:18px 0 8px}a{color:#2563eb}.template-page{min-width:0}.package-dialog p{overflow-wrap:anywhere}@media(max-width:600px){.page-header{align-items:flex-start}.package-dialog{--el-dialog-margin-top:3vh}.import-panel input{max-width:100%}}
</style>
