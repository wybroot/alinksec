<template>
  <div class="panel">
    <el-tabs v-model="tab" @tab-change="onTabChange">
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
          <el-table-column label="在线状态" width="140">
            <template #default="{ row }">
              <el-tag size="small" :type="row.allOnline ? 'success' : 'warning'" effect="plain">{{ row.allOnline ? '全部在线' : '含离线主机' }}</el-tag>
            </template>
          </el-table-column>
        </el-table>
        <div style="margin:18px 0 8px;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <h4 style="margin:0">升级批次与逐主机结果</h4>
          <el-button size="small" :loading="batchesLoading" @click="loadUpgradeBatches">{{ batchesLoaded ? '刷新升级批次' : '查看升级批次' }}</el-button>
        </div>
        <el-alert v-if="batchesError" type="error" :title="batchesError" :closable="false" style="margin-bottom:8px" />
        <el-table v-if="batchesLoaded" :data="upgradeBatches" v-loading="batchesLoading" stripe size="small" empty-text="暂无升级批次记录">
          <el-table-column prop="batch_id" label="批次编号" min-width="170" show-overflow-tooltip>
            <template #default="{ row }"><span class="mono">{{ row.batch_id }}</span></template>
          </el-table-column>
          <el-table-column prop="target_version" label="目标版本" width="110" />
          <el-table-column label="逐台状态（成功/失败/待派发/进行中/超时）" min-width="250">
            <template #default="{ row }">
              <span>共 {{ row.total }} 台 · 成功 {{ row.done_count || 0 }} / 失败 {{ row.failed_count || 0 }} / 待派发 {{ row.pending_count || 0 }} / 进行中 {{ (Number(row.sent_count || 0) + Number(row.received_count || 0) + Number(row.running_count || 0)) }} / 超时 {{ row.timeout_count || 0 }}</span>
            </template>
          </el-table-column>
          <el-table-column prop="created_at" label="创建时间" width="160" show-overflow-tooltip />
          <el-table-column label="操作" width="110" fixed="right">
            <template #default="{ row }">
              <el-button link type="primary" size="small" @click="openUpgradeBatch(row.batch_id)">逐主机结果</el-button>
            </template>
          </el-table-column>
        </el-table>
        <div v-if="selectedBatchId" style="margin-top:12px">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
            <span style="font-size:13px;font-weight:600">批次 <span class="mono">{{ selectedBatchId }}</span> 逐主机结果</span>
            <el-button link type="primary" size="small" :loading="batchDetailLoading" @click="openUpgradeBatch(selectedBatchId)">刷新本批</el-button>
          </div>
          <el-table :data="batchDetailRows" v-loading="batchDetailLoading" stripe size="small" empty-text="该批次暂无主机记录">
            <el-table-column label="主机" min-width="140" show-overflow-tooltip>
              <template #default="{ row }">{{ row.hostname || row.agent_id }}</template>
            </el-table-column>
            <el-table-column prop="reported_version" label="当前上报版本" width="120" />
            <el-table-column prop="target_version" label="目标版本" width="105" />
            <el-table-column label="批次结果" width="150">
              <template #default="{ row }">
                <el-tag size="small" :type="upgradeOutcomeMeta(row.upgrade_outcome).type">{{ upgradeOutcomeMeta(row.upgrade_outcome).label }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="cmd_id" label="指令编号" width="120" show-overflow-tooltip>
              <template #default="{ row }"><span class="mono">{{ row.cmd_id }}</span></template>
            </el-table-column>
            <el-table-column label="回执与回退说明" min-width="200" show-overflow-tooltip>
              <template #default="{ row }">
                <span>{{ row.result_message || '—' }}</span>
                <span v-if="row.late_ack" style="color:#d97706">（迟到回执：{{ row.late_ack.stage }} {{ row.late_ack.message || '' }}）</span>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <!-- ============ 操作审计 ============ -->
      <el-tab-pane v-if="isAdmin" label="操作审计" name="audit">
        <el-alert v-if="auditWarning" type="error" :title="auditWarning" show-icon :closable="false" style="margin-bottom:12px" />
        <div class="row" style="margin-bottom:12px;display:flex;gap:8px;align-items:center">
          <el-input v-model="auditFilter.action" size="small" placeholder="动作编码（如 protect_action）" clearable style="width:190px" @keyup.enter="searchAudit" />
          <el-input v-model="auditFilter.targetId" size="small" placeholder="目标/主机 ID" clearable style="width:160px" @keyup.enter="searchAudit" />
          <el-input v-model="auditFilter.commandId" size="small" placeholder="指令/批次 ID" clearable style="width:160px" @keyup.enter="searchAudit" />
          <el-select v-model="auditFilter.businessOk" size="small" placeholder="业务结果" clearable style="width:115px">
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
          <el-table-column prop="commandId" label="关联指令" width="160" show-overflow-tooltip>
            <template #default="{ row }">
              <el-button v-if="row.action === 'protect_rule_update' && row.commandId && row.commandId !== '—'" link type="primary" size="small" @click="openPolicySyncTrace(row.commandId)">查看同步批次</el-button>
              <span v-else>{{ row.commandId }}</span>
            </template>
          </el-table-column>
          <el-table-column prop="path" label="接口" min-width="180" class="mono" show-overflow-tooltip />
          <el-table-column label="结果" width="130">
            <template #default="{ row }">
              <el-tag size="small" :type="row.outcome.type" effect="plain">{{ row.outcome.label }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="ip" label="来源 IP" width="120" />
          <el-table-column prop="cost" label="耗时" width="80" />
        </el-table>
        <el-pagination v-model:current-page="page" :page-size="20" :total="total" layout="total, prev, pager, next" style="margin-top:12px" @current-change="loadAudit" />
      </el-tab-pane>

      <!-- ============ 合规报表 ============ -->
      <el-tab-pane label="合规报表" name="report" lazy><ReportPanel /></el-tab-pane>
      <el-tab-pane v-if="isAdmin" label="集中取证" name="evidence" lazy><EvidencePanel /></el-tab-pane>
      <el-tab-pane v-if="isAdmin" label="服务集群" name="cluster" lazy><ClusterPanel /></el-tab-pane>
      <el-tab-pane v-if="isAdmin" label="平台健康" name="ops-health" lazy><PlatformHealthPanel /></el-tab-pane>

      <el-tab-pane v-if="isAdmin" label="告警通道" name="notify">
        <div class="row" style="margin-bottom:12px;display:flex;gap:8px;align-items:center">
          <el-button type="primary" size="small" @click="openChannel()">新增 Webhook</el-button>
          <span class="hint">按通道厂商校验业务回执（HTTP 429 与厂商业务拒绝均视为未送达并进入退避重试；最多 5 次后标记为已耗尽）。</span>
        </div>
        <el-table :data="channels" stripe size="small">
          <el-table-column prop="name" label="名称" min-width="130" />
          <el-table-column label="通道类型" width="110">
            <template #default="{ row }">{{ providerLabel(row.provider) }}</template>
          </el-table-column>
          <el-table-column prop="webhook_url" label="Webhook 地址" min-width="240" show-overflow-tooltip />
          <el-table-column label="最低等级" width="105">
            <template #default="{ row }">{{ severityName(row.min_severity) }}</template>
          </el-table-column>
          <el-table-column label="投递统计" min-width="180">
            <template #default="{ row }">
              <span>送达 {{ row.delivered_count || 0 }} / 重试 {{ row.retrying_count || 0 }} / 限流 {{ row.rate_limited_count || 0 }} / 耗尽 {{ row.exhausted_count || 0 }}</span>
            </template>
          </el-table-column>
          <el-table-column label="状态" width="80">
            <template #default="{ row }"><el-tag size="small" :type="row.enabled ? 'success' : 'info'">{{ row.enabled ? '启用' : '停用' }}</el-tag></template>
          </el-table-column>
          <el-table-column label="操作" width="190">
            <template #default="{ row }">
              <el-button link type="success" size="small" :loading="testingChannelId === row.id" @click="runChannelTest(row)">测试发送</el-button>
              <el-button link type="primary" size="small" @click="openChannel(row)">编辑</el-button>
              <el-button link type="danger" size="small" @click="deleteChannel(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>

        <h4 style="margin:18px 0 8px">投递与业务回执记录</h4>
        <div class="row" style="margin-bottom:10px;display:flex;gap:8px;align-items:center">
          <el-select v-model="deliveryFilter.status" size="small" clearable placeholder="全部状态" style="width:140px" @change="resetAndLoadDeliveries">
            <el-option label="已送达" value="delivered" />
            <el-option label="重试中" value="retrying" />
            <el-option label="限流退避" value="rate_limited" />
            <el-option label="已耗尽" value="exhausted" />
            <el-option label="待核对" value="pending_verification" />
            <el-option label="已拒绝" value="rejected" />
          </el-select>
          <el-input v-model="deliveryFilter.testId" size="small" clearable placeholder="按测试编号查询 (TEST-...)" style="width:220px" @keyup.enter="resetAndLoadDeliveries" @clear="resetAndLoadDeliveries" />
          <el-button size="small" :loading="deliveriesLoading" @click="loadDeliveries">刷新</el-button>
          <span class="hint">送达 {{ deliverySummary.delivered || 0 }} · 重试中 {{ deliverySummary.retrying || 0 }} · 限流 {{ deliverySummary.rate_limited || 0 }} · 已耗尽 {{ deliverySummary.exhausted || 0 }} · 待核对 {{ deliverySummary.pending_verification || 0 }} · 已拒绝 {{ deliverySummary.rejected || 0 }}</span>
        </div>
        <el-alert v-if="deliveryError" type="error" :title="deliveryError" :closable="false" style="margin-bottom:8px" />
        <el-table :data="deliveries" v-loading="deliveriesLoading" stripe size="small">
          <el-table-column label="告警号 / 测试编号" min-width="180" show-overflow-tooltip>
            <template #default="{ row }">
              <el-tag v-if="row.delivery_kind === 'test'" size="small" type="info" effect="plain" style="margin-right:4px">测试</el-tag>
              <span class="mono">{{ row.alert_no }}</span>
            </template>
          </el-table-column>
          <el-table-column prop="channel_name" label="通道" width="120" show-overflow-tooltip />
          <el-table-column label="操作人" width="100" show-overflow-tooltip>
            <template #default="{ row }">{{ row.operator || '—' }}</template>
          </el-table-column>
          <el-table-column label="类型" width="96">
            <template #default="{ row }">{{ providerLabel(row.provider) }}</template>
          </el-table-column>
          <el-table-column label="投递状态" width="100">
            <template #default="{ row }">
              <el-tag size="small" :type="deliveryStatusTag(row.delivery_status).type">{{ deliveryStatusTag(row.delivery_status).label }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="attempts" label="尝试" width="60" />
          <el-table-column prop="http_status" label="HTTP" width="70" />
          <el-table-column prop="receipt_code" label="回执码" width="110" show-overflow-tooltip />
          <el-table-column prop="receipt_excerpt" label="回执摘要" min-width="180" show-overflow-tooltip />
          <el-table-column prop="last_error" label="最近错误" min-width="150" show-overflow-tooltip />
          <el-table-column label="操作" width="90" fixed="right">
            <template #default="{ row }">
              <el-button v-if="row.delivery_kind !== 'test' && row.delivery_status !== 'delivered'" link type="primary" size="small" :loading="retryingDeliveryId === row.id" @click="doRetryDelivery(row)">重新投递</el-button>
              <span v-else class="hint">—</span>
            </template>
          </el-table-column>
        </el-table>
        <el-pagination v-if="deliveryTotal > 0" v-model:current-page="deliveryFilter.page" :page-size="deliveryFilter.size" :total="deliveryTotal" layout="total, prev, pager, next" style="margin-top:12px" @current-change="loadDeliveries" />
      </el-tab-pane>
      <el-tab-pane v-if="isAdmin" label="用户管理" name="users" lazy><UserPanel /></el-tab-pane>
    </el-tabs>

    <!-- 策略同步批次追溯弹窗（BKL-035） -->
    <el-dialog v-model="policyTraceDlg" title="规则变更策略同步批次" width="min(860px, calc(100vw - 24px))">
      <div v-if="policyTraceLoading" style="padding:12px 0">正在查询策略同步批次…</div>
      <el-alert v-else-if="policyTraceError" type="error" :title="policyTraceError" :closable="false" />
      <template v-else-if="policyTrace">
        <p style="font-size:12px;color:#475569;margin-top:0">
          策略版本：<strong>{{ policyTrace.policyVersion || '—' }}</strong> · 批次编号：<span class="mono">{{ policyTrace.batchId || '—' }}</span>
          <span v-if="policyTrace.audit"> · 规则 {{ policyTrace.audit.target_id }} · 操作人 {{ policyTrace.audit.username || '—' }}</span>
        </p>
        <el-table :data="policyTrace.commands || []" stripe size="small" empty-text="本次规则变更时无在线主机即时下发（离线主机将在上线心跳时自动补同步）">
          <el-table-column label="主机" min-width="140" show-overflow-tooltip>
            <template #default="{ row }">{{ row.hostname || row.agent_id }}</template>
          </el-table-column>
          <el-table-column prop="cmd_id" label="同步指令 ID" min-width="180" show-overflow-tooltip>
            <template #default="{ row }"><span class="mono">{{ row.cmd_id }}</span></template>
          </el-table-column>
          <el-table-column prop="policy_version" label="下发版本" width="96" />
          <el-table-column label="指令状态" width="110">
            <template #default="{ row }">
              <el-tag size="small" :type="commandStatusMeta(row.status).type">{{ commandStatusMeta(row.status).label }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="result_message" label="回执说明" min-width="150" show-overflow-tooltip>
            <template #default="{ row }">{{ row.result_message || '—' }}</template>
          </el-table-column>
        </el-table>
      </template>
    </el-dialog>

    <!-- 灰度下发弹窗 -->
    <el-dialog v-model="dispatchDlg" title="灰度下发升级" width="520px">
      <p style="margin:0 0 10px;font-size:13px">目标：<strong>{{ dispatchPkg?.version }}</strong> / <span class="mono">{{ dispatchPkg?.platform }}</span></p>
      <div style="margin-bottom:10px">
        <div style="font-size:12px;color:#475569;margin-bottom:4px">选择纳管主机（按平台匹配与在线状态排序）</div>
        <el-select
          v-model="dispatchSelectedIds"
          multiple
          filterable
          clearable
          collapse-tags
          collapse-tags-tooltip
          :loading="dispatchHostsLoading"
          placeholder="搜索主机名 / IP / Agent ID 选择目标主机"
          style="width:100%"
        >
          <el-option
            v-for="h in dispatchHostOptions"
            :key="h.agentId"
            :label="`${h.host} (${h.ip})`"
            :value="h.agentId"
          >
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;width:100%">
              <span>{{ h.host }} <span class="hint">{{ h.ip }} · v{{ h.ver }}</span></span>
              <span style="display:inline-flex;gap:4px;align-items:center">
                <el-tag size="small" :type="h.connectionStatus === 'online' ? 'success' : 'info'" effect="plain">{{ h.connectionStatus === 'online' ? '在线' : '离线' }}</el-tag>
                <el-tag v-if="h.platformKey && dispatchPkg?.platform && h.platformKey !== dispatchPkg.platform" size="small" type="warning" effect="plain">平台 {{ h.platformKey }}</el-tag>
              </span>
            </div>
          </el-option>
        </el-select>
        <div v-if="dispatchHostsError" class="hint" style="color:#d97706;margin-top:4px">{{ dispatchHostsError }}（仍可在下方手工粘贴 Agent ID）</div>
      </div>
      <div style="font-size:12px;color:#475569;margin-bottom:4px">或补充手工输入 Agent ID（可选，逗号或换行分隔）</div>
      <el-input v-model="dispatchAgents" type="textarea" :rows="3" placeholder="Agent ID 列表，逗号或换行分隔" />
      <template #footer>
        <el-button @click="dispatchDlg = false">取消</el-button>
        <el-button type="primary" :loading="busy" @click="doDispatch">下发</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="channelDlg" :title="channelForm.id ? '编辑告警通道' : '新增告警通道'" width="500px">
      <el-form label-width="96px">
        <el-form-item label="名称" required><el-input v-model="channelForm.name" maxlength="64" /></el-form-item>
        <el-form-item label="通道类型">
          <el-select v-model="channelForm.provider" style="width:180px">
            <el-option label="通用网关 (generic)" value="generic" />
            <el-option label="钉钉机器人 (dingtalk)" value="dingtalk" />
            <el-option label="企业微信 (wecom)" value="wecom" />
            <el-option label="飞书机器人 (feishu)" value="feishu" />
          </el-select>
        </el-form-item>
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
import { computed, onMounted, ref } from 'vue'
import UserPanel from '../components/UserPanel.vue'
import ReportPanel from '../components/ReportPanel.vue'
import EvidencePanel from '../components/EvidencePanel.vue'
import ClusterPanel from '../components/ClusterPanel.vue'
import PlatformHealthPanel from '../components/PlatformHealthPanel.vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { getUser, fetchAllHosts, fetchUpgradePackages, uploadUpgradePackage, dispatchUpgrade, fetchAgentVersions, fetchUpgradeBatches, fetchUpgradeBatchDetail, fetchAuditLogs, fetchPolicySyncTrace, fetchNotifyChannels, createNotifyChannel, updateNotifyChannel, removeNotifyChannel, testNotifyChannel, fetchNotifyDeliveries, retryNotifyDelivery } from '../api'
import { formatAuditAction, formatAuditTarget, formatBusinessOutcome, formatAuditHealthWarning, isCriticalAudit } from '../utils/auditLog'
import { commandStatusMeta } from '../utils/hostOperations'
import { formatUpgradeDispatchMessage, hostPlatformKey, mergeDispatchAgentIds, sortDispatchHosts, upgradeOutcomeMeta } from '../utils/upgradeBatches'

const tab = ref('upgrade')
const busy = ref(false)
const isAdmin = getUser()?.role === 'admin'

/* ---- 升级 ---- */
const packages = ref([])
const versions = ref([])
const upgradeBatches = ref([])
const batchesLoaded = ref(false)
const batchesLoading = ref(false)
const batchesError = ref('')
const selectedBatchId = ref('')
const batchDetailRows = ref([])
const batchDetailLoading = ref(false)
const upVersion = ref('')
const upPlatform = ref('linux-amd64')
const pkgFile = ref(null)
const dispatchDlg = ref(false)
const dispatchPkg = ref(null)
const dispatchSelectedIds = ref([])
const dispatchHosts = ref([])
const dispatchHostsLoading = ref(false)
const dispatchHostsError = ref('')
const dispatchAgents = ref('')
const dispatchHostOptions = computed(() =>
  sortDispatchHosts(dispatchHosts.value, dispatchPkg.value?.platform).map((h) => ({
    ...h,
    platformKey: hostPlatformKey(h),
  })),
)

const msg = (t, type = 'success') => ElMessage({ message: t, type, duration: 2200 })

async function loadUpgrade() {
  const [pkgs, vers] = await Promise.all([fetchUpgradePackages(), fetchAgentVersions()])
  packages.value = pkgs || []
  versions.value = (vers || []).map((v) => ({ version: v.version, count: v.count, allOnline: Boolean(v.all_online) }))
}

async function loadUpgradeBatches() {
  batchesLoading.value = true
  batchesError.value = ''
  try {
    upgradeBatches.value = (await fetchUpgradeBatches(20)) || []
    batchesLoaded.value = true
  } catch (e) {
    batchesError.value = e?.message || '升级批次加载失败'
  } finally {
    batchesLoading.value = false
  }
}

async function openUpgradeBatch(batchId) {
  if (!batchId) return
  selectedBatchId.value = batchId
  batchDetailLoading.value = true
  try {
    batchDetailRows.value = (await fetchUpgradeBatchDetail(batchId)) || []
  } catch (e) {
    msg(e?.message || '批次明细加载失败', 'error')
  } finally {
    batchDetailLoading.value = false
  }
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

async function openDispatch(row) {
  dispatchPkg.value = row
  dispatchSelectedIds.value = []
  dispatchAgents.value = ''
  dispatchHostsError.value = ''
  dispatchDlg.value = true
  dispatchHostsLoading.value = true
  try {
    dispatchHosts.value = (await fetchAllHosts()) || []
  } catch (e) {
    dispatchHosts.value = []
    dispatchHostsError.value = e?.message || '主机列表加载失败'
  } finally {
    dispatchHostsLoading.value = false
  }
}

async function doDispatch() {
  const agentIds = mergeDispatchAgentIds(dispatchSelectedIds.value, dispatchAgents.value)
  if (!agentIds.length) return msg('请选择或填写目标 Agent ID', 'warning')
  busy.value = true
  try {
    const r = await dispatchUpgrade(dispatchPkg.value.id, agentIds)
    msg(formatUpgradeDispatchMessage(r, agentIds.length))
    dispatchDlg.value = false
    await loadUpgradeBatches()
    if (r?.batchId) await openUpgradeBatch(r.batchId)
  } catch (e) {
    msg(e?.message || '下发失败', 'error')
  } finally {
    busy.value = false
  }
}

/* ---- 审计 ---- */
const auditLogs = ref([])
const auditWarning = ref(null)
const auditFilter = ref({ action: '', targetId: '', commandId: '', businessOk: null, criticalOnly: false })
const page = ref(1)
const total = ref(0)
const policyTraceDlg = ref(false)
const policyTraceLoading = ref(false)
const policyTraceError = ref('')
const policyTrace = ref(null)

async function openPolicySyncTrace(batchId) {
  policyTraceDlg.value = true
  policyTraceLoading.value = true
  policyTraceError.value = ''
  policyTrace.value = null
  try {
    policyTrace.value = await fetchPolicySyncTrace({ batchId })
  } catch (e) {
    policyTraceError.value = e?.message || '策略同步批次查询失败'
  } finally {
    policyTraceLoading.value = false
  }
}

function buildAuditFilterParams() {
  const f = {}
  if (auditFilter.value.action.trim()) f.action = auditFilter.value.action.trim()
  if (auditFilter.value.targetId.trim()) f.targetId = auditFilter.value.targetId.trim()
  if (auditFilter.value.commandId.trim()) f.commandId = auditFilter.value.commandId.trim()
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
    action: l.action || '',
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

/* ---- 告警通道与回执 ---- */
const channels = ref([])
const channelDlg = ref(false)
const channelBusy = ref(false)
const channelForm = ref({ id: null, name: '', provider: 'generic', webhookUrl: '', minSeverity: 3, enabled: true })
const testingChannelId = ref(null)
const deliveries = ref([])
const deliveryTotal = ref(0)
const deliverySummary = ref({ delivered: 0, retrying: 0, rate_limited: 0, exhausted: 0, pending_verification: 0, rejected: 0 })
const deliveryFilter = ref({ status: '', testId: '', page: 1, size: 20 })
const deliveriesLoading = ref(false)
const deliveryError = ref('')
const retryingDeliveryId = ref(null)
const severityName = (value) => ({ 1: '低危及以上', 2: '中危及以上', 3: '高危及以上', 4: '严重' }[Number(value)] || '高危及以上')
const providerLabel = (provider) => ({ generic: '通用网关', dingtalk: '钉钉', wecom: '企业微信', feishu: '飞书' }[provider || 'generic'] || provider || '通用网关')
const deliveryStatusTag = (st) => ({
  delivered: { type: 'success', label: '已送达' },
  retrying: { type: 'warning', label: '重试中' },
  rate_limited: { type: 'warning', label: '限流退避' },
  exhausted: { type: 'danger', label: '已耗尽' },
  pending_verification: { type: 'warning', label: '待核对' },
  rejected: { type: 'danger', label: '已拒绝' },
}[st] || { type: 'info', label: st || '未知' })

async function loadChannels() {
  if (isAdmin) channels.value = await fetchNotifyChannels()
}

async function loadDeliveries() {
  if (!isAdmin) return
  deliveriesLoading.value = true
  try {
    const res = await fetchNotifyDeliveries({
      status: deliveryFilter.value.status,
      testId: deliveryFilter.value.testId,
      page: deliveryFilter.value.page,
      size: deliveryFilter.value.size,
    })
    deliveries.value = res?.list || []
    deliveryTotal.value = Number(res?.total ?? deliveries.value.length)
    deliverySummary.value = res?.summary || { delivered: 0, retrying: 0, rate_limited: 0, exhausted: 0, pending_verification: 0, rejected: 0 }
    deliveryError.value = ''
  } catch (e) {
    deliveryError.value = e?.message || '投递记录加载失败'
  } finally {
    deliveriesLoading.value = false
  }
}

function resetAndLoadDeliveries() {
  deliveryFilter.value.page = 1
  loadDeliveries()
}

function onTabChange(name) {
  if (name === 'notify' && isAdmin) {
    loadChannels()
    loadDeliveries()
  }
}

function openChannel(row) {
  channelForm.value = row
    ? { id: row.id, name: row.name, provider: row.provider || 'generic', webhookUrl: row.webhook_url, minSeverity: Number(row.min_severity), enabled: !!row.enabled }
    : { id: null, name: '', provider: 'generic', webhookUrl: '', minSeverity: 3, enabled: true }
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

async function runChannelTest(row) {
  try {
    await ElMessageBox.confirm(
      `确认向已登记的测试接收方（通道“${row.name}”，类型 ${providerLabel(row.provider)}）发送一条连通性测试消息？`,
      '确认测试接收方',
      { confirmButtonText: '确认发送', cancelButtonText: '取消', type: 'info' },
    )
  } catch { return }
  testingChannelId.value = row.id
  try {
    const res = await testNotifyChannel(row.id, { recipientConfirmed: true, recipient: row.name })
    const tid = res?.testId ? `，编号 ${res.testId}` : ''
    if (res?.verificationRequired || res?.deliveryStatus === 'pending_verification') {
      msg(`通道测试结果待核对（${res?.error || '需核对实际回执'}${tid}），请在下方投递记录确认`, 'warning')
    } else if (res?.accepted) {
      msg(`通道测试成功（HTTP ${res.httpStatus} / 回执码 ${res.receiptCode || 'OK'}${tid}）`)
    } else {
      msg(`通道测试被拒绝：${res?.error || '未知原因'}${tid}`, 'error')
    }
  } catch (e) {
    msg(e?.message || '通道测试失败', 'error')
  } finally {
    testingChannelId.value = null
    await loadDeliveries()
  }
}

async function doRetryDelivery(row) {
  retryingDeliveryId.value = row.id
  try {
    const updated = await retryNotifyDelivery(row.id)
    if (updated?.delivery_status === 'delivered') msg(`告警 ${row.alert_no} 重新投递已确认送达`)
    else msg(`告警 ${row.alert_no} 重新投递仍未确认：${updated?.last_error || updated?.delivery_status}`, 'warning')
    await Promise.all([loadChannels(), loadDeliveries()])
  } catch (e) {
    msg(e?.message || '重新投递失败', 'error')
  } finally {
    retryingDeliveryId.value = null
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
