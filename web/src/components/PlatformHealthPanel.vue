<template>
  <section class="ops-health-panel" aria-label="平台健康">
    <div class="ops-toolbar">
      <div>
        <h3>平台运维健康与自监控</h3>
        <p class="hint">当前页可见时每 30 秒读取状态。手动巡检会同步更新告警。</p>
      </div>
      <div class="ops-actions">
        <el-button :loading="loading" :disabled="checking || retentionRunning" @click="refresh()">刷新状态</el-button>
        <el-button type="primary" :loading="checking" :disabled="loading || retentionRunning" @click="refresh(true)">立即巡检并更新告警</el-button>
      </div>
    </div>

    <el-alert v-if="error" :title="error" type="error" :closable="false" role="alert" style="margin-bottom:12px" />
    <p v-if="loading && !data" role="status">正在采集平台健康指标…</p>

    <template v-if="data">
      <el-alert
        :title="error ? '刷新失败，以下为上次成功读取的快照' : overallTitle(data.overall)"
        :description="`状态采样：${fmtTime(data.checkedAt)} · 运行模式：${data.mode === 'cluster' ? '多副本集群' : '单实例'}`"
        :type="error ? 'warning' : overallAlertType(data.overall)"
        :closable="false"
        show-icon
        style="margin-bottom:12px"
      />
      <el-alert
        v-if="data.externalWatchdogRequired"
        type="info"
        :closable="false"
        title="平台失联告警"
        description="平台失联时内部告警可能无法送达。请在宿主机启用独立监控 alinksec-watchdog.timer，核对外部通知通道。"
        style="margin-bottom:16px"
      />

      <div class="check-summary" aria-label="组件检查筛选">
        <button v-for="filter in filters" :key="filter.key" type="button" :aria-pressed="filter.key === selected"
          @click="selected = filter.key"><span>{{ filter.label }}</span><b>{{ filter.count }}</b></button>
      </div>
      <div v-if="compact" class="check-cards">
        <p v-if="!visibleRows.length">当前条件下没有检查项</p>
        <article v-for="row in visibleRows" :key="row.title">
          <header><strong>{{ row.title }}</strong><el-tag size="small" :type="tagType(row.status)">{{ statusLabel(row.status) }}</el-tag></header>
          <p>{{ row.summary }}</p>
          <small v-if="row.reason">{{ row.reason }}</small>
          <p v-if="row.runbook && row.runbook !== '—'">{{ row.runbook }}</p>
        </article>
      </div>
      <el-table v-else :data="visibleRows" stripe size="small" empty-text="当前条件下没有检查项">
        <el-table-column prop="title" label="检查域" min-width="150" />
        <el-table-column label="状态" width="110">
          <template #default="{ row }">
            <el-tag size="small" :type="tagType(row.status)">{{ statusLabel(row.status) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="summary" label="当前观测" min-width="240" />
        <el-table-column prop="reason" label="判定码" width="210" show-overflow-tooltip />
        <el-table-column prop="runbook" label="处置建议" min-width="260" show-overflow-tooltip />
      </el-table>

      <div v-if="certAffectedAgents.length" class="dispatch-section" aria-label="证书到期与轮换异常主机">
        <div class="dispatch-header">
          <div>
            <h4>证书到期 / 轮换待激活主机明细（最多展示前 10 台）</h4>
            <p class="hint">按到期时间升序排列，便于直接定位需在主机详情执行在线换证（ROTATE_CERT）或重注册的目标。</p>
          </div>
        </div>
        <el-table :data="certAffectedAgents" stripe size="small">
          <el-table-column prop="hostname" label="主机名" min-width="150" />
          <el-table-column prop="ip" label="IP" width="130" />
          <el-table-column label="证书状态" width="125">
            <template #default="{ row }">
              <el-tag size="small" :type="certStateTag(row.state)">{{ certStateLabel(row.state) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="到期时间" width="170">
            <template #default="{ row }">{{ fmtTime(row.expiresAt) }}</template>
          </el-table-column>
          <el-table-column label="轮换待激活" width="100">
            <template #default="{ row }">{{ row.pendingRotation ? '是' : '否' }}</template>
          </el-table-column>
          <el-table-column label="操作" width="95" fixed="right">
            <template #default="{ row }">
              <el-button link type="primary" size="small" @click="locateHost(row)">定位主机</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div v-if="optionalEngines.length" class="dispatch-section" aria-label="可选引擎就绪矩阵">
        <div class="dispatch-header">
          <div>
            <h4>可选引擎就绪矩阵（ClamAV / 原生 YARA / SCAP）</h4>
            <p class="hint">可选引擎默认不随基础成品开箱启用；仅状态为“就绪/运行中”的主机具备对应能力，其余主机明确视为未覆盖。</p>
          </div>
        </div>
        <el-table :data="optionalEngines" stripe size="small" empty-text="暂无可选引擎状态">
          <el-table-column prop="title" label="可选引擎" min-width="150" />
          <el-table-column prop="totalHosts" label="纳管主机" width="85" />
          <el-table-column label="就绪 / 运行中" width="110">
            <template #default="{ row }">
              <el-tag size="small" :type="Number(row.ready || 0) + Number(row.running || 0) > 0 ? 'success' : 'info'">
                {{ Number(row.ready || 0) + Number(row.running || 0) }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="disabled" label="未启用" width="75" />
          <el-table-column prop="unavailable" label="不可用" width="75" />
          <el-table-column prop="stale" label="过期" width="70" />
          <el-table-column prop="unsupported" label="未构建/不支持" width="115" />
          <el-table-column prop="offline" label="离线" width="70" />
          <el-table-column prop="deliveryBoundary" label="交付与覆盖边界" min-width="260" show-overflow-tooltip />
        </el-table>
      </div>

      <div v-if="latencyTelemetry.length" class="dispatch-section" aria-label="端到端时延观测">
        <div class="dispatch-header">
          <div>
            <h4>端到端时延观测（实测分位 · 排除离线补传与时钟偏移）</h4>
            <p class="hint">按每条链路的实际起止时间戳独立统计最近 256 条在线样本；无样本时显式标记“样本不足”，不以探针耗时冒充端到端达标。</p>
          </div>
        </div>
        <el-table :data="latencyTelemetry" stripe size="small" empty-text="暂无时延观测链路">
          <el-table-column prop="title" label="观测链路" min-width="165" />
          <el-table-column label="参考目标" width="95">
            <template #default="{ row }">&lt; {{ row.targetReferenceMs }} ms</template>
          </el-table-column>
          <el-table-column label="状态" width="105">
            <template #default="{ row }">
              <el-tag size="small" :type="latencyStatusTag(row.status)">{{ latencyStatusLabel(row.status) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="样本 / 排除" width="110">
            <template #default="{ row }">{{ row.sampleCount ?? 0 }} / {{ row.excludedSamples ?? 0 }}</template>
          </el-table-column>
          <el-table-column label="P50 / P95 / P99 (ms)" width="175">
            <template #default="{ row }">
              <span v-if="row.p95Ms != null">{{ row.p50Ms }} / {{ row.p95Ms }} / {{ row.p99Ms }}</span>
              <span v-else>—</span>
            </template>
          </el-table-column>
          <el-table-column prop="boundary" label="起止点与排除边界" min-width="260" show-overflow-tooltip />
        </el-table>
      </div>

      <div v-if="assetFreshness.length" class="dispatch-section" aria-label="全网资产采集健康度">
        <div class="dispatch-header">
          <div>
            <h4>全网资产采集健康度（在线主机逐类别覆盖与时效）</h4>
            <p class="hint">按在线主机区分完整采集、部分失败、采集失败、超 24 小时陈旧及尚未观测；采集失败不视为资产为空。</p>
          </div>
        </div>
        <el-table :data="assetFreshness" stripe size="small" empty-text="暂无在线主机资产观测">
          <el-table-column prop="title" label="资产类别" min-width="120" />
          <el-table-column prop="onlineHosts" label="在线主机" width="85" />
          <el-table-column prop="complete" label="完整采集" width="85" />
          <el-table-column label="部分/失败" width="95">
            <template #default="{ row }">
              <el-tag size="small" :type="Number(row.partial || 0) + Number(row.failed || 0) > 0 ? 'warning' : 'success'">
                {{ Number(row.partial || 0) + Number(row.failed || 0) }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="stale" label="超24h陈旧" width="95" />
          <el-table-column prop="unobserved" label="尚未观测" width="85" />
        </el-table>
      </div>

      <div v-if="agentRuntimeHealth" class="dispatch-section" aria-label="Agent 运行态与本地配额健康">
        <div class="dispatch-header">
          <div>
            <h4>Agent 运行态、本地队列与隔离对账健康（在线主机汇总）</h4>
            <p class="hint">汇总各在线主机最近一次 agent-resources 运行态上报，集中暴露离线队列拒收/淘汰、工作目录超限、隔离对账待复核或元数据损坏主机。</p>
          </div>
          <div class="dispatch-pills">
            <el-tag size="small" :type="tagType(agentRuntimeHealth.status)">{{ statusLabel(agentRuntimeHealth.status) }}</el-tag>
            <el-tag size="small" type="info">在线 {{ agentRuntimeHealth.onlineHosts ?? 0 }} / 已上报 {{ agentRuntimeHealth.observedHosts ?? 0 }}</el-tag>
            <el-tag size="small" :type="(agentRuntimeHealth.queuePressureHosts || 0) > 0 ? 'danger' : 'success'">队列压力 {{ agentRuntimeHealth.queuePressureHosts ?? 0 }}</el-tag>
            <el-tag size="small" :type="(agentRuntimeHealth.workdirPressureHosts || 0) > 0 ? 'danger' : 'success'">目录超限 {{ agentRuntimeHealth.workdirPressureHosts ?? 0 }}</el-tag>
            <el-tag size="small" :type="(agentRuntimeHealth.quarantineReviewHosts || 0) > 0 ? 'warning' : 'success'">隔离待复核 {{ agentRuntimeHealth.quarantineReviewHosts ?? 0 }}</el-tag>
            <el-tag size="small" :type="(agentRuntimeHealth.quarantineCorruptHosts || 0) > 0 ? 'danger' : 'success'">元数据损坏 {{ agentRuntimeHealth.quarantineCorruptHosts ?? 0 }}</el-tag>
            <el-tag size="small" :type="(agentRuntimeHealth.backoffHosts || 0) > 0 ? 'warning' : 'info'">资源退避 {{ agentRuntimeHealth.backoffHosts ?? 0 }}</el-tag>
            <el-tag size="small" :type="(agentRuntimeHealth.manualPausedHosts || 0) > 0 ? 'warning' : 'info'">人工暂停 {{ agentRuntimeHealth.manualPausedHosts ?? 0 }}</el-tag>
          </div>
        </div>
        <el-table v-if="runtimeAffectedHosts.length" :data="runtimeAffectedHosts" stripe size="small" style="margin-top:8px">
          <el-table-column prop="hostname" label="异常主机" min-width="150" />
          <el-table-column prop="ip" label="IP" width="130" />
          <el-table-column label="级别" width="90">
            <template #default="{ row }">
              <el-tag size="small" :type="tagType(row.severity)">{{ statusLabel(row.severity) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="运行态异常项" min-width="260">
            <template #default="{ row }">
              <el-tag v-for="code in row.issues || []" :key="code" size="small" :type="runtimeIssueTag(code)" style="margin-right:6px">
                {{ runtimeIssueLabel(code) }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column label="操作" width="95" fixed="right">
            <template #default="{ row }">
              <el-button link type="primary" size="small" @click="locateHost(row)">定位主机</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="dispatch-section" aria-label="指令分批调度与节流">
        <div class="dispatch-header">
          <div>
            <h4>指令分批调度与节流</h4>
            <p class="hint">大批量任务按批次与速率上限分波次持久化派发（紧急处置指令优先直通，重启后自动续推）。</p>
          </div>
          <div v-if="dispatchData" class="dispatch-pills">
            <el-tag size="small" type="info">批大小 {{ dispatchConfig.batchSize ?? '—' }} / 间隔 {{ dispatchConfig.batchIntervalMs ?? '—' }} ms</el-tag>
            <el-tag size="small" type="info">速率上限 {{ dispatchConfig.maxDispatchesPerSecond ?? '—' }}/s（重连突限 {{ dispatchConfig.reconnectBurstPerAgent ?? '—' }}）</el-tag>
            <el-tag size="small" :type="(dispatchQueue.pendingCritical || 0) > 0 ? 'warning' : 'success'">
              就绪 {{ dispatchQueue.pendingReady ?? 0 }} · 预约波次 {{ dispatchQueue.pendingScheduled ?? 0 }} · 紧急 {{ dispatchQueue.pendingCritical ?? 0 }} · 节流累计 {{ dispatchRate.throttledTotal ?? 0 }}
            </el-tag>
          </div>
        </div>

        <el-alert v-if="dispatchError" :title="dispatchError" type="warning" :closable="false" role="alert" style="margin-bottom:10px" />

        <el-table v-if="dispatchData" :data="recentBatches" stripe size="small" empty-text="暂无多主机分批下发记录">
          <el-table-column prop="batch_id" label="批次 ID" min-width="180" show-overflow-tooltip />
          <el-table-column prop="type" label="指令类型" width="130" />
          <el-table-column label="优先级" width="90">
            <template #default="{ row }">
              <el-tag size="small" :type="priorityTag(row.priority)">{{ priorityLabel(row.priority) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="total" label="总数" width="75" />
          <el-table-column prop="pending_scheduled" label="待波次" width="80" />
          <el-table-column prop="pending_ready" label="待下发" width="80" />
          <el-table-column prop="sent" label="已下发" width="80" />
          <el-table-column prop="done" label="已完成" width="80" />
          <el-table-column label="失败/超时" width="95">
            <template #default="{ row }">
              {{ Number(row.failed || 0) + Number(row.timeout || 0) }}
            </template>
          </el-table-column>
          <el-table-column label="创建时间" width="165">
            <template #default="{ row }">{{ fmtTime(row.created_at) }}</template>
          </el-table-column>
        </el-table>
      </div>

      <div class="dispatch-section" aria-label="数据保留与归档清理">
        <div class="dispatch-header">
          <div>
            <h4>数据保留与归档清理</h4>
            <p class="hint">覆盖审计、告警、原始日志、指令、历史任务、报表快照、取证与临时物料；引用保护对象不会被误删，归档失败不删库。</p>
          </div>
          <div class="ops-actions">
            <el-button size="small" :loading="retentionRunning" :disabled="loading || checking || !!error" @click="runRetention(true)">试算清理 (Dry-Run)</el-button>
            <el-button size="small" type="warning" :loading="retentionRunning" :disabled="loading || checking || !!error" @click="runRetention(false)">立即执行归档清理</el-button>
          </div>
        </div>

        <el-alert v-if="retentionError" :title="retentionError" type="warning" :closable="false" role="alert" style="margin-bottom:10px" />

        <div v-if="retentionData" class="dispatch-pills" style="margin-bottom:10px">
          <el-tag size="small" :type="tagType(retentionData.overallStatus)">整体 {{ statusLabel(retentionData.overallStatus) }}</el-tag>
          <el-tag size="small" type="info">待清理积压 {{ retentionData.totalExpiredBacklog ?? 0 }} 条</el-tag>
          <el-tag size="small" type="info">最高配额 {{ retentionData.maxQuotaPercent ?? 0 }}%</el-tag>
          <el-tag size="small" type="info">归档占用 {{ fmtBytes(retentionData.archiveStorageBytes) }}</el-tag>
          <el-tag v-if="(retentionData.failedDomains || 0) > 0" size="small" type="danger">失败域 {{ retentionData.failedDomains }}</el-tag>
        </div>

        <el-table v-if="retentionData" :data="retentionDomains" stripe size="small" empty-text="暂无保留域数据">
          <el-table-column prop="title" label="数据域" min-width="130" />
          <el-table-column prop="retentionDays" label="保留期(天)" width="90" />
          <el-table-column label="先归档" width="75">
            <template #default="{ row }">{{ row.archiveBeforeDelete ? '是' : '否' }}</template>
          </el-table-column>
          <el-table-column prop="rowCount" label="当前条数" width="90" />
          <el-table-column prop="expiredRowsPending" label="待清理" width="80" />
          <el-table-column label="占用估算" width="100">
            <template #default="{ row }">{{ fmtBytes(row.storedBytes) }}</template>
          </el-table-column>
          <el-table-column label="配额占比" width="85">
            <template #default="{ row }">{{ row.quotaPercent ?? 0 }}%</template>
          </el-table-column>
          <el-table-column label="最近状态" width="100">
            <template #default="{ row }">
              <el-tag v-if="row.lastRun" size="small" :type="runStatusTag(row.lastRun.status)">{{ row.lastRun.status }}</el-tag>
              <span v-else>未运行</span>
            </template>
          </el-table-column>
          <el-table-column label="最近说明" min-width="180" show-overflow-tooltip>
            <template #default="{ row }">
              {{ row.lastRun?.error || (row.lastRun?.archive_sha256 ? `sha256:${String(row.lastRun.archive_sha256).slice(0, 12)}…` : '—') }}
            </template>
          </el-table-column>
        </el-table>

        <el-table v-if="retentionRuns.length" :data="retentionRuns" stripe size="small" style="margin-top:10px" empty-text="暂无归档清理记录">
          <el-table-column prop="domain" label="域" width="110" />
          <el-table-column prop="trigger_type" label="触发方式" width="95" />
          <el-table-column label="结果" width="95">
            <template #default="{ row }">
              <el-tag size="small" :type="runStatusTag(row.status)">{{ row.status }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="archived_rows" label="归档" width="70" />
          <el-table-column prop="deleted_rows" label="清理" width="70" />
          <el-table-column prop="skipped_referenced_rows" label="保护跳过" width="85" />
          <el-table-column label="归档校验/异常" min-width="200" show-overflow-tooltip>
            <template #default="{ row }">{{ row.error || row.archive_sha256 || '—' }}</template>
          </el-table-column>
          <el-table-column label="完成时间" width="165">
            <template #default="{ row }">{{ fmtTime(row.finished_at_ms) }}</template>
          </el-table-column>
        </el-table>
      </div>
    </template>
  </section>
</template>

<script setup>
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { fetchOpsDispatchStatus, fetchOpsHealth, fetchOpsRetention, triggerOpsHealthCheck, triggerOpsRetentionRun } from '../api'

const props = defineProps({ active: { type: Boolean, default: true } })
const viewport = window.matchMedia('(max-width: 760px)')
const compact = ref(viewport.matches)
const updateViewport = () => { compact.value = viewport.matches }
const router = useRouter()
const locateHost = row => {
  const kw = row?.hostname || row?.ip || row?.agentId || ''
  if (kw && router) router.push({ path: '/hosts', query: { keyword: kw } })
}

const data = ref(null)
const dispatchData = ref(null)
const retentionData = ref(null)
const loading = ref(false)
const checking = ref(false)
const retentionRunning = ref(false)
const error = ref('')
const dispatchError = ref('')
const retentionError = ref('')
let alive = true

const selected = ref('all')
const rows = computed(() => {
  const checks = data.value?.checks || {}
  const order = ['database', 'disk', 'queue', 'audit', 'engines', 'certificates', 'backup', 'retention']
  const keys = new Set([...order, ...Object.keys(checks)])
  return [...keys].map(key => checks[key]).filter(Boolean)
})
const matches = (row, key) => {
  if (key === 'all') return true
  if (key === 'attention') return !['ok', 'external'].includes(row.status)
  return row.status === key
}
const filters = computed(() => [
  ['all', '全部检查'], ['attention', '需关注'], ['ok', '正常'], ['external', '外部接管'],
].map(([key, label]) => ({ key, label, count: rows.value.filter(row => matches(row, key)).length })))
const visibleRows = computed(() => rows.value.filter(row => matches(row, selected.value)))
const optionalEngines = computed(() => Array.isArray(data.value?.optionalEngines) ? data.value.optionalEngines : [])
const latencyTelemetry = computed(() => Array.isArray(data.value?.latencyTelemetry) ? data.value.latencyTelemetry : [])
const assetFreshness = computed(() => Array.isArray(data.value?.assetFreshness) ? data.value.assetFreshness : [])
const agentRuntimeHealth = computed(() => data.value?.agentRuntimeHealth && typeof data.value.agentRuntimeHealth === 'object' ? data.value.agentRuntimeHealth : null)
const certAffectedAgents = computed(() => Array.isArray(data.value?.checks?.certificates?.affectedAgents) ? data.value.checks.certificates.affectedAgents : [])
const runtimeAffectedHosts = computed(() => Array.isArray(agentRuntimeHealth.value?.affectedHosts) ? agentRuntimeHealth.value.affectedHosts : [])
const certStateTag = state => ({ expired: 'danger', expiring_7d: 'danger', expiring_30d: 'warning', pending_rotation: 'info' }[state] || 'info')
const certStateLabel = state => ({ expired: '已到期', expiring_7d: '7日内到期', expiring_30d: '30日内到期', pending_rotation: '轮换待激活' }[state] || state || '未知')
const runtimeIssueTag = code => ({ quarantine_corrupt: 'danger', workdir_pressure: 'danger', queue_pressure: 'danger', quarantine_review: 'warning', backoff: 'warning', manual_paused: 'info' }[code] || 'info')
const runtimeIssueLabel = code => ({ quarantine_corrupt: '隔离元数据损坏', workdir_pressure: '工作目录超限', queue_pressure: '离线队列受压', quarantine_review: '隔离待人工复核', backoff: '资源自适应退避', manual_paused: '人工暂停采集' }[code] || code)
const latencyStatusTag = status => ({ within_target: 'success', above_target: 'warning', insufficient_samples: 'info' }[status] || 'info')
const latencyStatusLabel = status => ({ within_target: '参考内', above_target: '超出参考', insufficient_samples: '样本不足' }[status] || status || '未知')

const retentionDomains = computed(() => retentionData.value?.domains || [])
const retentionRuns = computed(() => retentionData.value?.runs || [])

const runStatusTag = status => ({
  succeeded: 'success',
  dry_run: 'info',
  failed: 'danger'
}[status] || 'info')

const fmtBytes = bytes => {
  const n = Number(bytes || 0)
  if (!Number.isFinite(n) || n <= 0) return '0 B'
  if (n >= 1073741824) return `${(n / 1073741824).toFixed(2)} GiB`
  if (n >= 1048576) return `${(n / 1048576).toFixed(2)} MiB`
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KiB`
  return `${n} B`
}

const dispatchConfig = computed(() => dispatchData.value?.config || {})
const dispatchQueue = computed(() => dispatchData.value?.queue || {})
const dispatchRate = computed(() => dispatchData.value?.rateLimiter || {})
const recentBatches = computed(() => dispatchData.value?.recentBatches || [])

const priorityTag = p => {
  const n = Number(p)
  if (n <= 10) return 'danger'
  if (n <= 30) return 'warning'
  if (n <= 50) return 'info'
  return ''
}

const priorityLabel = p => {
  const n = Number(p)
  if (n <= 10) return '紧急'
  if (n <= 30) return '高'
  if (n <= 50) return '普通'
  return '批量'
}

const overallTitle = status => ({
  ok: '平台运维健康正常',
  degraded: '平台存在降级项，请查看需关注的检查',
  critical: '平台存在严重异常（请立即排查）'
}[status] || '平台状态未知')

const overallAlertType = status => ({
  ok: 'success',
  degraded: 'warning',
  critical: 'error'
}[status] || 'info')

const tagType = status => ({
  ok: 'success',
  degraded: 'warning',
  critical: 'danger',
  external: 'info'
}[status] || 'info')

const statusLabel = status => ({
  ok: '正常',
  degraded: '降级',
  critical: '严重',
  external: '外部接管'
}[status] || status || '未知')

const fmtTime = iso => {
  if (!iso) return '—'
  const parsed = new Date(iso)
  if (Number.isNaN(parsed.getTime())) return String(iso)
  return parsed.toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai', hour12: false })
}

async function refreshDispatch() {
  dispatchError.value = ''
  try {
    const res = await fetchOpsDispatchStatus()
    if (alive) dispatchData.value = res
  } catch (e) {
    if (alive) {
      dispatchData.value = null
      dispatchError.value = e?.message || '读取指令调度状态失败'
    }
  }
}

async function refreshRetention() {
  retentionError.value = ''
  try {
    const res = await fetchOpsRetention()
    if (alive) retentionData.value = res
  } catch (e) {
    if (alive) {
      retentionData.value = null
      retentionError.value = e?.message || '读取数据保留状态失败'
    }
  }
}

async function runRetention(dryRun) {
  retentionRunning.value = true
  retentionError.value = ''
  try {
    const res = await triggerOpsRetentionRun({ domain: 'all', dryRun })
    if (alive) {
      retentionData.value = res?.overview || retentionData.value
      ElMessage.success(dryRun ? '已完成保留清理试算' : '已完成数据归档与安全清理')
    }
  } catch (e) {
    if (alive) retentionError.value = e?.message || '执行数据保留清理失败'
  } finally {
    if (alive) retentionRunning.value = false
  }
}

async function refresh(notify = false) {
  if (loading.value || checking.value || retentionRunning.value) return
  const pending = notify ? checking : loading
  pending.value = true
  try {
    const res = await (notify ? triggerOpsHealthCheck() : fetchOpsHealth())
    if (!alive) return
    if (!res?.checkedAt || !Object.keys(res.checks || {}).length) throw new Error('平台健康数据不完整')
    data.value = res
    error.value = ''
    if (notify) ElMessage.success('已完成平台巡检')
    await Promise.all([refreshDispatch(), refreshRetention()])
  } catch (e) {
    if (alive) error.value = e?.message || '读取平台健康状态失败'
  } finally {
    pending.value = false
  }
}

function refreshVisible() {
  if (props.active && document.visibilityState === 'visible') refresh()
}

let timer
watch(() => props.active, refreshVisible)
onMounted(() => {
  viewport.addEventListener('change', updateViewport)
  document.addEventListener('visibilitychange', refreshVisible)
  timer = setInterval(refreshVisible, 30000)
  refreshVisible()
})
onBeforeUnmount(() => {
  alive = false
  clearInterval(timer)
  viewport.removeEventListener('change', updateViewport)
  document.removeEventListener('visibilitychange', refreshVisible)
})
</script>

<style scoped>
.check-summary { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:8px; margin:16px 0; }
.check-summary button { display:flex; align-items:center; justify-content:space-between; background:#f5f8fa; color:#466270; cursor:pointer; font-size:13px; padding:10px 14px; border-radius:9px; border:1px solid #e0e9ee; }
.check-summary button[aria-pressed=true] { border-color:#128776; color:#076558; background:#eaf8f5; }
.check-summary b { font-size:20px; }
.check-cards article { border-bottom:1px solid #e0e9ee; padding:12px 0; font-size:13px; overflow-wrap:anywhere; }
.check-cards header { display:flex; gap:8px; justify-content:space-between; }
.check-cards p { margin:6px 0; line-height:1.6; color:#435768; }
@media(max-width:760px) { .check-summary { grid-template-columns:repeat(2,minmax(0,1fr)); } .ops-actions .el-button { margin:0; } }
.ops-health-panel { min-width: 0; }
.ops-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 16px; margin-bottom: 14px; flex-wrap: wrap; }
.ops-actions { display: flex; gap: 8px; flex-wrap: wrap; }
h3 { margin: 0 0 4px; }
h4 { margin: 0 0 4px; font-size: 14px; }
.hint { margin: 0; color: #94a3b8; font-size: 12px; }
.dispatch-section { margin-top: 20px; }
.dispatch-header { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; margin-bottom: 10px; flex-wrap: wrap; }
.dispatch-pills { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
</style>
