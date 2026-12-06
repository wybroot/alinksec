<template>
  <div class="panel">
    <el-tabs v-model="tab">
      <!-- ============ Agent 升级 ============ -->
      <el-tab-pane label="Agent 升级" name="upgrade">
        <div class="row" style="margin-bottom:12px;display:flex;gap:8px;align-items:center">
          <el-input v-model="upVersion" placeholder="版本号，如 1.2.0" style="width:160px" />
          <el-select v-model="upPlatform" style="width:170px">
            <el-option label="linux-amd64" value="linux-amd64" />
            <el-option label="linux-arm64" value="linux-arm64" />
            <el-option label="windows-amd64" value="windows-amd64" />
          </el-select>
          <input ref="pkgFile" type="file" style="display:none" @change="onPkgFile" />
          <el-button type="primary" size="small" :disabled="!upVersion || !upPlatform" @click="pkgFile.click()">上传升级包</el-button>
          <span class="hint">上传后 Agent 侧校验 SHA256 并原子替换，退出后由 systemd/SCM 拉起新版本，旧版本保留可回滚</span>
        </div>
        <el-table :data="packages" stripe size="small">
          <el-table-column prop="version" label="版本" width="110" />
          <el-table-column prop="platform" label="平台" width="140" />
          <el-table-column label="SHA256" min-width="220">
            <template #default="{ row }"><span class="mono">{{ String(row.sha256 || '').slice(0, 24) }}…</span></template>
          </el-table-column>
          <el-table-column prop="notes" label="说明" min-width="160" show-overflow-tooltip />
          <el-table-column label="操作" width="110">
            <template #default="{ row }">
              <el-button type="primary" link size="small" @click="openDispatch(row)">灰度下发</el-button>
            </template>
          </el-table-column>
        </el-table>
        <h4 style="margin:16px 0 8px">版本分布（心跳实时）</h4>
        <el-table :data="versions" stripe size="small">
          <el-table-column prop="version" label="Agent 版本" min-width="140" />
          <el-table-column prop="count" label="主机数" width="120" />
        </el-table>
      </el-tab-pane>

      <!-- ============ 操作审计 ============ -->
      <el-tab-pane v-if="isAdmin" label="操作审计" name="audit">
        <el-alert v-if="auditWarning" type="error" :title="auditWarning" show-icon :closable="false" style="margin-bottom:12px" />
        <div class="row" style="margin-bottom:12px;display:flex;gap:8px;align-items:center">
          <el-input v-model="auditFilter.action" size="small" placeholder="动作编码（如 protect_action）" clearable style="width:200px" />
          <el-select v-model="auditFilter.businessOk" size="small" placeholder="业务结果" clearable style="width:120px">
            <el-option label="成功" :value="true" />
            <el-option label="失败" :value="false" />
          </el-select>
          <el-checkbox v-model="auditFilter.criticalOnly" size="small">仅关键操作</el-checkbox>
          <el-button type="primary" size="small" @click="searchAudit">筛选</el-button>
        </div>
        <el-table :data="auditLogs" stripe size="small">
          <el-table-column prop="time" label="时间" width="150" />
          <el-table-column prop="username" label="操作人" width="100" />
          <el-table-column label="动作" min-width="140">
            <template #default="{ row }">
              <el-tag size="small" :type="row.critical ? 'danger' : methodType(row.method)" effect="plain">{{ row.actionLabel }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="target" label="目标与摘要" min-width="180" show-overflow-tooltip />
          <el-table-column prop="commandId" label="关联指令" width="140" show-overflow-tooltip />
          <el-table-column prop="path" label="接口" min-width="180" class="mono" show-overflow-tooltip />
          <el-table-column label="结果" width="130">
            <template #default="{ row }">
              <el-tag size="small" :type="row.outcome.type" effect="plain">{{ row.outcome.label }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="ip" label="来源 IP" width="120" />
          <el-table-column prop="cost" label="耗时" width="80" />
        </el-table>
        <el-pagination v-model:current-page="page" :page-size="20" :total="total" layout="prev, pager, next" style="margin-top:12px" @current-change="loadAudit" />
      </el-tab-pane>

      <!-- ============ 合规报表 ============ -->
      <el-tab-pane label="合规报表" name="report" lazy><ReportPanel /></el-tab-pane>
      <el-tab-pane v-if="isAdmin" label="集中取证" name="evidence" lazy><EvidencePanel /></el-tab-pane>
      <el-tab-pane v-if="isAdmin" label="服务集群" name="cluster" lazy><ClusterPanel /></el-tab-pane>
      <el-tab-pane v-if="isAdmin" label="平台健康" name="ops-health" lazy><PlatformHealthPanel /></el-tab-pane>

      <el-tab-pane v-if="isAdmin" label="告警通道" name="notify">
        <div class="row" style="margin-bottom:12px;display:flex;gap:8px;align-items:center">
          <el-button type="primary" size="small" @click="openChannel()">新增 Webhook</el-button>
          <span class="hint">仅推送达到通道设定等级的告警。Webhook 返回 2xx 才会视为投递成功。</span>
        </div>
        <el-table :data="channels" stripe size="small">
          <el-table-column prop="name" label="名称" min-width="140" />
          <el-table-column prop="webhook_url" label="Webhook 地址" min-width="280" show-overflow-tooltip />
          <el-table-column label="最低等级" width="110">
            <template #default="{ row }">{{ severityName(row.min_severity) }}</template>
          </el-table-column>
          <el-table-column label="状态" width="90">
            <template #default="{ row }"><el-tag size="small" :type="row.enabled ? 'success' : 'info'">{{ row.enabled ? '启用' : '停用' }}</el-tag></template>
          </el-table-column>
          <el-table-column label="操作" width="120">
            <template #default="{ row }">
              <el-button link type="primary" size="small" @click="openChannel(row)">编辑</el-button>
              <el-button link type="danger" size="small" @click="deleteChannel(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>
      <el-tab-pane v-if="isAdmin" label="用户管理" name="users" lazy><UserPanel /></el-tab-pane>
    </el-tabs>

    <!-- 灰度下发弹窗 -->
    <el-dialog v-model="dispatchDlg" title="灰度下发升级" width="420px">
      <p style="margin:0 0 8px;font-size:13px">目标：{{ dispatchPkg?.version }} / {{ dispatchPkg?.platform }}</p>
      <el-input v-model="dispatchAgents" type="textarea" :rows="4" placeholder="Agent ID 列表，逗号或换行分隔" />
      <template #footer>
        <el-button @click="dispatchDlg = false">取消</el-button>
        <el-button type="primary" :loading="busy" @click="doDispatch">下发</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="channelDlg" :title="channelForm.id ? '编辑告警通道' : '新增告警通道'" width="500px">
      <el-form label-width="96px">
        <el-form-item label="名称" required><el-input v-model="channelForm.name" maxlength="64" /></el-form-item>
        <el-form-item label="Webhook" required><el-input v-model="channelForm.webhookUrl" placeholder="https://example.com/webhook" /></el-form-item>
        <el-form-item label="最低等级">
          <el-select v-model="channelForm.minSeverity" style="width:160px">
            <el-option label="低危及以上" :value="1" />
            <el-option label="中危及以上" :value="2" />
            <el-option label="高危及以上" :value="3" />
            <el-option label="严重" :value="4" />
          </el-select>
        </el-form-item>
        <el-form-item label="启用"><el-switch v-model="channelForm.enabled" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="channelDlg = false">取消</el-button>
        <el-button type="primary" :loading="channelBusy" @click="saveChannel">保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { onMounted, ref } from 'vue'
import UserPanel from '../components/UserPanel.vue'
import ReportPanel from '../components/ReportPanel.vue'
import EvidencePanel from '../components/EvidencePanel.vue'
import ClusterPanel from '../components/ClusterPanel.vue'
import PlatformHealthPanel from '../components/PlatformHealthPanel.vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { getUser, fetchUpgradePackages, uploadUpgradePackage, dispatchUpgrade, fetchAgentVersions, fetchAuditLogs, fetchNotifyChannels, createNotifyChannel, updateNotifyChannel, removeNotifyChannel } from '../api'
import { formatAuditAction, formatAuditTarget, formatBusinessOutcome, formatAuditHealthWarning, isCriticalAudit } from '../utils/auditLog'

const tab = ref('upgrade')
const busy = ref(false)
const isAdmin = getUser()?.role === 'admin'

/* ---- 升级 ---- */
const packages = ref([])
const versions = ref([])
const upVersion = ref('')
const upPlatform = ref('linux-amd64')
const pkgFile = ref(null)
const dispatchDlg = ref(false)
const dispatchPkg = ref(null)
const dispatchAgents = ref('')

const msg = (t, type = 'success') => ElMessage({ message: t, type, duration: 2200 })

async function loadUpgrade() {
  const [pkgs, vers] = await Promise.all([fetchUpgradePackages(), fetchAgentVersions()])
  packages.value = pkgs || []
  versions.value = (vers || []).map((v) => ({ version: v.version, count: v.count }))
}

function onPkgFile(e) {
  const file = e.target.files?.[0]
  e.target.value = ''
  if (!file) return
  busy.value = true
  uploadUpgradePackage(file, upVersion.value, upPlatform.value, '')
    .then((r) => { msg(`升级包 ${r?.version} 上传成功`); loadUpgrade() })
    .catch((err) => msg(err?.message || '上传失败', 'error'))
    .finally(() => { busy.value = false })
}

function openDispatch(row) {
  dispatchPkg.value = row
  dispatchAgents.value = ''
  dispatchDlg.value = true
}

async function doDispatch() {
  const agentIds = dispatchAgents.value.split(/[\n,，\s]+/).filter(Boolean)
  if (!agentIds.length) return msg('请填写目标 Agent ID', 'warning')
  busy.value = true
  try {
    const r = await dispatchUpgrade(dispatchPkg.value.id, agentIds)
    msg(`已向 ${r?.dispatched ?? agentIds.length} 台主机下发升级指令`)
    dispatchDlg.value = false
  } catch (e) {
    msg(e?.message || '下发失败', 'error')
  } finally {
    busy.value = false
  }
}

/* ---- 审计 ---- */
const auditLogs = ref([])
const auditWarning = ref(null)
const auditFilter = ref({ action: '', businessOk: null, criticalOnly: false })
const page = ref(1)
const total = ref(0)

function buildAuditFilterParams() {
  const f = {}
  if (auditFilter.value.action.trim()) f.action = auditFilter.value.action.trim()
  if (auditFilter.value.businessOk === true || auditFilter.value.businessOk === false) {
    f.businessOk = auditFilter.value.businessOk
  }
  if (auditFilter.value.criticalOnly) f.critical = true
  return f
}

async function loadAudit() {
  const data = await fetchAuditLogs(page.value, 20, buildAuditFilterParams())
  total.value = Number(data?.total || 0)
  auditWarning.value = formatAuditHealthWarning(data?.health)
  auditLogs.value = (data?.list || []).map((l) => ({
    time: fmtTime(l.created_at),
    username: l.username || '—',
    method: l.method,
    actionLabel: formatAuditAction(l),
    critical: isCriticalAudit(l),
    target: formatAuditTarget(l),
    commandId: l.command_id || '—',
    path: l.path,
    outcome: formatBusinessOutcome(l),
    ip: l.source_ip || '—',
    cost: `${l.cost_ms ?? 0}ms`,
  }))
}

function searchAudit() {
  page.value = 1
  return loadAudit()
}

const fmtTime = (iso) => {
  if (!iso) return '—'
  const d = new Date(iso)
  const p = (x) => String(x).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}

const methodType = (m) => ({ POST: 'primary', PUT: 'warning', DELETE: 'danger' }[m] || 'info')

/* ---- 告警通道 ---- */
const channels = ref([])
const channelDlg = ref(false)
const channelBusy = ref(false)
const channelForm = ref({ id: null, name: '', webhookUrl: '', minSeverity: 3, enabled: true })
const severityName = (value) => ({ 1: '低危及以上', 2: '中危及以上', 3: '高危及以上', 4: '严重' }[Number(value)] || '高危及以上')

async function loadChannels() {
  if (isAdmin) channels.value = await fetchNotifyChannels()
}

function openChannel(row) {
  channelForm.value = row
    ? { id: row.id, name: row.name, webhookUrl: row.webhook_url, minSeverity: Number(row.min_severity), enabled: !!row.enabled }
    : { id: null, name: '', webhookUrl: '', minSeverity: 3, enabled: true }
  channelDlg.value = true
}

async function saveChannel() {
  if (!channelForm.value.name.trim() || !channelForm.value.webhookUrl.trim()) return msg('请填写通道名称和 Webhook 地址', 'warning')
  channelBusy.value = true
  try {
    const form = { ...channelForm.value }
    if (form.id) await updateNotifyChannel(form.id, form)
    else await createNotifyChannel(form)
    channelDlg.value = false
    await loadChannels()
    msg('告警通道已保存')
  } catch (e) {
    msg(e?.message || '保存失败', 'error')
  } finally {
    channelBusy.value = false
  }
}

async function deleteChannel(row) {
  try {
    await ElMessageBox.confirm(`删除告警通道“${row.name}”后将停止后续投递，是否继续？`, '删除告警通道', { type: 'warning' })
    await removeNotifyChannel(row.id)
    await loadChannels()
    msg('告警通道已删除')
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') msg(e?.message || '删除失败', 'error')
  }
}

onMounted(() => { loadUpgrade(); if (isAdmin) loadAudit(); loadChannels() })
</script>

<style scoped>
.row { flex-wrap: wrap }
.hint { font-size: 12px; color: #94a3b8 }
.mono { font-family: ui-monospace, Consolas, monospace; font-size: 12px }
</style>
