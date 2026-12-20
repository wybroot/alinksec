<template>
  <div class="panel">
    <p v-if="loadError" role="alert">{{ loadError }} <el-button size="small" @click="load">重试</el-button></p>
    <div class="toolbar" style="margin-bottom:10px;display:flex;flex-wrap:wrap;gap:8px;align-items:center">
      <el-input v-model="keyword" placeholder="搜索标题 / 主机 / 告警编号" clearable style="width:240px" @keyup.enter="changeFilter" @clear="changeFilter" />
      <el-select v-model="eventType" placeholder="事件类型" clearable style="width:155px" @change="changeFilter">
        <el-option label="进程防护 (process)" value="process" />
        <el-option label="勒索诱饵 (decoy_tamper)" value="decoy_tamper" />
        <el-option label="勒索加密 (ransomware)" value="ransomware" />
        <el-option label="文件防篡改 (file_tamper)" value="file_tamper" />
        <el-option label="登录防护 (login)" value="login" />
        <el-option label="病毒查杀 (virus)" value="virus" />
        <el-option label="主机离线 (host_offline)" value="host_offline" />
        <el-option label="平台自检 (platform_health)" value="platform_health" />
        <el-option label="Agent 自保护 (self_defense)" value="self_defense" />
      </el-select>
      <el-button @click="changeFilter">查询</el-button>
      <el-tag v-if="agentFilter" closable type="info" @close="clearAgentFilter">仅看主机：{{ agentFilter }}</el-tag>
    </div>
    <el-tabs v-model="tab" @tab-change="changeFilter">
      <el-tab-pane label="全部" name="all" />
      <el-tab-pane label="严重" name="critical" />
      <el-tab-pane label="高危" name="high" />
      <el-tab-pane label="待处置" name="open" />
    </el-tabs>
    <el-table :data="alerts" stripe>
      <el-table-column label="级别" width="80">
        <template #default="{ row }"><el-tag size="small" :type="sevType(row.sev)" :effect="row.sev === 'critical' ? 'dark' : 'light'">{{ sevLabel(row.sev) }}</el-tag></template>
      </el-table-column>
      <el-table-column label="类型" width="130"><template #default="{ row }"><span class="mono">{{ row.type }}</span></template></el-table-column>
      <el-table-column label="内容" min-width="260"><template #default="{ row }">
        {{ row.text }}
        <el-tag v-if="row.legacySeverity" size="small" type="info">历史等级，沿用旧含义</el-tag>
        <el-button v-if="['windows_kernel_file_etw', 'linux_writer_evidence'].includes(row.detail?.attribution?.source)" link type="primary" size="small" @click="evidence = row">查看归因证据</el-button>
        <el-button v-if="row.detail?.binary_capture" link :type="row.detail.binary_capture.status === 'captured' ? 'warning' : 'danger'" size="small" @click="captureDlg = row">{{ row.detail.binary_capture.status === 'captured' ? '查看样本捕获' : '样本捕获失败' }}</el-button>
      </template></el-table-column>
      <el-table-column label="主机" width="140" show-overflow-tooltip>
        <template #default="{ row }">
          <el-button v-if="row.agentId && row.agentId !== 'platform' && row.host && row.host !== '—'" link type="primary" size="small" @click="jumpToHost(row)">{{ row.host }}</el-button>
          <span v-else>{{ row.host || '—' }}</span>
        </template>
      </el-table-column>
      <el-table-column prop="time" label="时间" width="150" />
      <el-table-column label="状态" width="90">
        <template #default="{ row }"><el-tag size="small" :type="row.done ? 'success' : 'danger'" effect="plain">{{ row.done ? '已处理' : '待处理' }}</el-tag></template>
      </el-table-column>
      <el-table-column label="操作" width="120" fixed="right">
        <template #default="{ row }">
          <el-button v-if="!row.done && !readOnly" link type="primary" size="small" :loading="row._busy" @click="handle(row, '标记已处理')">标记已处理</el-button>
          <el-button v-if="!row.done && !readOnly" link size="small" :loading="row._busy" @click="handle(row, '已忽略')">忽略</el-button>
          <span v-else style="font-size:12px;color:#94a3b8">{{ row.handler }}</span>
        </template>
      </el-table-column>
    </el-table>
    <el-pagination v-model:current-page="page" :page-size="100" :total="total" layout="total, prev, pager, next" @current-change="load" />
    <el-dialog :model-value="!!evidence" title="勒索进程归因证据" width="min(680px, 94vw)" top="5vh" style="max-height:90vh;overflow-y:auto" @close="evidence = null">
      <RansomAttribution v-if="evidence" :detail="evidence.detail" :action="evidence.action" />
    </el-dialog>
    <el-dialog :model-value="!!captureDlg" title="进程二进制样本捕获证据" width="min(600px, 94vw)" @close="captureDlg = null">
      <el-descriptions v-if="captureDlg?.detail?.binary_capture" :column="1" border size="small">
        <el-descriptions-item label="捕获结果">
          <el-tag size="small" :type="captureDlg.detail.binary_capture.status === 'captured' ? 'success' : 'danger'">
            {{ captureDlg.detail.binary_capture.status === 'captured' ? '已捕获（非破坏性副本）' : '捕获失败（未宣称成功）' }}
          </el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="处置动作">{{ captureDlg.action || '—' }}</el-descriptions-item>
        <el-descriptions-item label="进程实例"><span class="mono">{{ captureDlg.detail.binary_capture.process_key || '—' }}</span></el-descriptions-item>
        <el-descriptions-item label="可执行路径"><span class="mono">{{ captureDlg.detail.binary_capture.exe_path || '—' }}</span></el-descriptions-item>
        <el-descriptions-item v-if="captureDlg.detail.binary_capture.capture_id" label="样本标识"><span class="mono">{{ captureDlg.detail.binary_capture.capture_id }}</span></el-descriptions-item>
        <el-descriptions-item v-if="captureDlg.detail.binary_capture.sha256" label="SHA-256"><span class="mono">{{ captureDlg.detail.binary_capture.sha256 }}</span></el-descriptions-item>
        <el-descriptions-item v-if="captureDlg.detail.binary_capture.size_bytes" label="样本大小">{{ captureDlg.detail.binary_capture.size_bytes }} 字节</el-descriptions-item>
        <el-descriptions-item v-if="captureDlg.detail.binary_capture.evidence_key" label="证据索引"><span class="mono">{{ captureDlg.detail.binary_capture.evidence_key }}</span></el-descriptions-item>
        <el-descriptions-item v-if="captureDlg.detail.binary_capture.reason" label="失败原因">{{ captureDlg.detail.binary_capture.reason }}</el-descriptions-item>
      </el-descriptions>
      <div v-if="isAdmin && captureDlg?.detail?.binary_capture?.status === 'captured' && captureDlg.agentId" style="margin-top:12px;display:flex;align-items:center;gap:12px;flex-wrap:wrap">
        <el-button v-if="Number(captureDlg.detail.binary_capture.size_bytes || 0) <= 1048576" type="primary" size="small" :loading="pullingSample" @click="pullProcessSample(captureDlg)">拉取至集中取证库</el-button>
        <span v-else style="font-size:12px;color:#64748b">样本超过 1 MiB 集中取证上限，请按宿主受控流程线下提取。</span>
      </div>
    </el-dialog>
  </div>
</template>

<script setup>
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { collectEvidence, fetchAlertPage, getUser, handleAlert } from '../api'
import { sevType, sevLabel } from '../utils/format'
import RansomAttribution from '../components/RansomAttribution.vue'

// 数据源：GET /api/alerts → t_alert；处置/忽略 POST /api/alerts/{id}/handle（M3 闭环）
const alerts = ref([])
const route = useRoute()
const router = useRouter()
const jumpToHost = row => {
  const kw = row?.host && row.host !== '—' ? row.host : (row?.agentId || '')
  if (kw && router) router.push({ path: '/hosts', query: { keyword: kw } })
}
const VALID_TABS = new Set(['all', 'critical', 'high', 'open'])
const tab = ref(VALID_TABS.has(route.query?.tab) ? route.query.tab : 'all')
const keyword = ref(typeof route.query?.keyword === 'string' ? route.query.keyword : '')
const eventType = ref(typeof route.query?.eventType === 'string' ? route.query.eventType : '')
const agentFilter = ref(typeof route.query?.agentId === 'string' ? route.query.agentId : '')
const clearAgentFilter = () => {
  agentFilter.value = ''
  if (route.query?.agentId && router) {
    const next = { ...route.query }
    delete next.agentId
    router.replace({ path: '/alerts', query: next })
  }
  changeFilter()
}
watch(() => route.query?.agentId, (nextAgent) => {
  const normalized = typeof nextAgent === 'string' ? nextAgent : ''
  if (normalized !== agentFilter.value) {
    agentFilter.value = normalized
    changeFilter()
  }
})
watch(() => route.query?.tab, (nextTab) => {
  const normalized = VALID_TABS.has(nextTab) ? nextTab : 'all'
  if (normalized !== tab.value) {
    tab.value = normalized
    changeFilter()
  }
})
const evidence = ref(null)
const captureDlg = ref(null)
const pullingSample = ref(false)
const readOnly = getUser()?.role === 'viewer'
const isAdmin = getUser()?.role === 'admin'
const loadError = ref('')
const page=ref(1), total=ref(0)
let generation=0
async function load() {
  const request=++generation
  try {
    const data=await fetchAlertPage({page:page.value,size:100,tab:tab.value,keyword:keyword.value,eventType:eventType.value,agentId:agentFilter.value})
    if(request!==generation)return
    alerts.value=data.list;total.value=data.total;loadError.value=''
    if(page.value>1 && !data.list.length){page.value=1;await load()}
  }catch(e){if(request!==generation)return;alerts.value=[];total.value=0;loadError.value=e?.message || '告警加载失败'}
}
function changeFilter(){page.value=1;load()}

const msg = t => ElMessage({ message: t, type: 'success', duration: 1800 })

const handle = async (row, remark) => {
  row._busy = true
  try {
    await handleAlert(row.id, remark)
    msg(remark === '已忽略' ? '已标记忽略' : '已标记处理；未下发主机动作')
    await load()
  } catch (e) {
    ElMessage({ message: e?.message || '操作失败', type: 'error' })
    await load()
  } finally {
    row._busy = false
  }
}

const pullProcessSample = async (row) => {
  if (!row?.agentId || !row?.id) return
  try {
    const { value } = await ElMessageBox.prompt('填写拉取用途（1 至 256 字），样本将以 SHA-256 绑定写入集中取证库（≤1 MiB）。', '拉取进程样本至集中取证库', {
      confirmButtonText: '发起拉取',
      cancelButtonText: '取消',
      inputValue: `排查进程样本 ${row.detail?.binary_capture?.capture_id || row.id}`,
      inputValidator: v => (!!v?.trim() && v.trim().length <= 256) || '请填写 1 至 256 字用途',
    })
    pullingSample.value = true
    await collectEvidence({ agentId: row.agentId, kind: 'process_sample', findingId: null, alertId: row.id, reason: value.trim() })
    msg('已提交集中取证拉取请求，请在「系统管理 → 集中取证」查看与下载')
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage({ message: e?.message || '拉取请求失败', type: 'error' })
  } finally {
    pullingSample.value = false
  }
}

onMounted(load)
</script>
