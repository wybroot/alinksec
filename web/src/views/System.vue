<template>
  <div class="panel">
    <el-tabs v-model="tab" @tab-change="onTabChange">
      <!-- ============ Agent 升级 ============ -->
      <el-tab-pane label="Agent 升级" name="upgrade">
        <header class="upgrade-head">
          <div><h3>Agent 升级</h3><p>选择对应平台的程序，再按主机或分组分批更新。</p></div>
          <el-button @click="loadUpgrade" :loading="loadingUpgrade">刷新版本</el-button>
          <el-button v-if="isAdmin" type="primary" @click="uploadDlg = true">上传升级包</el-button>
        </header>
        <el-alert v-if="upgradeError" type="error" :title="upgradeError" :closable="false" />
        <div class="upgrade-stats">
          <div><span>纳管主机</span><b>{{ sumVersions('count') }}</b></div>
          <div><span>已上报看护能力</span><b>{{ sumVersions('capable_count') }}</b></div>
          <div><span>当前在线</span><b>{{ sumVersions('online_count') }}</b></div>
          <div><span>可用升级包</span><b>{{ loadedUpgrade ? packages.length : '—' }}</b></div>
        </div>
        <div class="upgrade-note">旧客户端未上报看护能力时，可在「主机管理 → 详情 → 本机更新」检查 Linux 标准服务的更新包。</div>
        <el-table v-loading="loadingUpgrade" :data="packages" stripe size="small" empty-text="暂无升级包，请由管理员上传对应平台的 Agent 程序">
          <el-table-column prop="version" label="版本" min-width="150" />
          <el-table-column prop="platform" label="平台" width="140" />
          <el-table-column prop="sha256" label="SHA256" min-width="220" show-overflow-tooltip>
            <template #default="{ row }"><span class="mono">{{ row.sha256 }}</span></template>
          </el-table-column>
          <el-table-column prop="notes" label="说明" min-width="160" show-overflow-tooltip />
          <el-table-column v-if="canDispatch" label="操作" fixed="right" width="110">
            <template #default="{ row }">
              <el-button type="primary" link size="small" @click="openDispatch(row)">灰度下发</el-button>
            </template>
          </el-table-column>
        </el-table>
        <h4 style="margin:16px 0 8px">版本分布（心跳实时）</h4>
        <el-table :data="versions" stripe size="small">
          <el-table-column prop="version" label="Agent 版本" min-width="140" />
          <el-table-column prop="count" label="主机数" width="120" />
          <el-table-column prop="capable_count" label="已上报看护能力" min-width="130" />
          <el-table-column prop="online_count" label="在线数" width="90" />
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
          <el-alert v-if="detailError" :title="detailError" type="error" :closable="false" />
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
            <span style="font-size:13px;font-weight:600">批次 <span class="mono">{{ selectedBatchId }}</span> 逐主机结果</span>
            <el-button link type="primary" size="small" :loading="batchDetailLoading" @click="refreshBatch">刷新本批</el-button>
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
        <header class="upgrade-head">
          <div><h3>操作审计</h3><p>按完整 ID 精确筛选。规则变更记录关联策略同步批次，可用单台主机的同步指令反查。</p></div>
          <el-button @click="openPolicySyncTrace()">反查策略指令</el-button>
        </header>
        <div class="audit-filters">
          <el-select v-model="auditFilter.action" placeholder="全部动作" aria-label="审计动作" filterable allow-create default-first-option clearable>
            <el-option v-for="(label, code) in ACTION_LABELS" :key="code" :value="code" :label="label + ' · ' + code" />
          </el-select>
          <el-input v-model="auditFilter.targetId" placeholder="目标/主机 ID" clearable @keyup.enter="searchAudit" />
          <el-input v-model="auditFilter.commandId" placeholder="指令/批次 ID" clearable @keyup.enter="searchAudit" />
          <el-select v-model="auditFilter.businessOk" placeholder="业务结果" aria-label="业务结果" clearable>
            <el-option label="成功" :value="true" />
            <el-option label="失败" :value="false" />
          </el-select>
          <el-checkbox v-model="auditFilter.criticalOnly">仅关键操作</el-checkbox>
          <div><el-button type="primary" @click="searchAudit">筛选</el-button><el-button @click="resetAudit">重置</el-button></div>
        </div>
        <el-alert v-if="auditWarning" type="error" :title="auditWarning" show-icon :closable="false" />
        <el-alert v-if="auditError" type="error" :title="auditError" :closable="false">
          <el-button link type="primary" @click="loadAudit()">重试查询</el-button>
        </el-alert>
        <section v-else-if="compact" v-loading="auditLoading" class="audit-cards">
          <p v-if="!auditLoading && !auditLogs.length">没有符合条件的审计记录</p>
          <article v-for="row in auditLogs" :key="row.id" class="audit-card">
            <header>
              <strong>{{ row.actionLabel }}</strong>
              <el-tag size="small" :type="row.outcome.type">{{ row.outcome.label }}</el-tag>
            </header>
            <div>{{ row.username }} · {{ row.time }} <b v-if="row.critical">关键操作</b></div>
            <div>{{ row.target }}</div>
            <div v-if="row.commandId !== '—'" class="mono">{{ row.commandId }}</div>
            <el-button v-if="row.action === 'protect_rule_update' && row.commandId !== '—'" link type="primary" @click="openPolicySyncTrace(row.commandId)">查看同步批次</el-button>
            <details><summary>请求信息</summary>{{ row.method }} {{ row.path }}<br>来源 IP {{ row.ip }} · {{ row.cost }}</details>
          </article>
        </section>
        <el-table v-else v-loading="auditLoading" :data="auditLogs" stripe size="small" empty-text="没有符合条件的审计记录">
          <el-table-column prop="time" label="时间" width="150" />
          <el-table-column prop="username" label="操作人" width="100" />
          <el-table-column label="动作" min-width="140">
            <template #default="{ row }">
              <el-tag size="small" :type="row.critical ? 'danger' : methodType(row.method)" effect="plain">{{ row.actionLabel }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="target" label="目标与摘要" min-width="180" show-overflow-tooltip />
          <el-table-column prop="commandId" label="关联指令 / 批次" width="180" show-overflow-tooltip>
            <template #default="{ row }">
              <div class="mono">{{ row.commandId }}</div>
              <el-button v-if="row.action === 'protect_rule_update' && row.commandId !== '—'" link type="primary" size="small" @click="openPolicySyncTrace(row.commandId)">查看同步批次</el-button>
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
        <el-pagination v-if="!auditError" class="audit-pages" :current-page="page" :page-size="20" :total="total"
          :pager-count="5" :small="compact" layout="slot, prev, pager, next" :disabled="auditLoading" @update:current-page="loadAudit">
          <span class="audit-total">共 {{ total }} 条</span>
        </el-pagination>
      </el-tab-pane>

      <!-- ============ 合规报表 ============ -->
      <el-tab-pane label="合规报表" name="report" lazy><ReportPanel /></el-tab-pane>
      <el-tab-pane v-if="isAdmin" label="集中取证" name="evidence" lazy><EvidencePanel /></el-tab-pane>
      <el-tab-pane v-if="isAdmin" label="服务集群" name="cluster" lazy><ClusterPanel /></el-tab-pane>
      <el-tab-pane v-if="isAdmin" label="平台健康" name="ops-health" lazy><PlatformHealthPanel :active="tab === 'ops-health'" /></el-tab-pane>

      <el-tab-pane v-if="isAdmin" label="告警通道" name="notify">
        <div class="row" style="margin-bottom:12px;display:flex;gap:8px;align-items:center">
          <el-button type="primary" size="small" @click="openChannel()">新增 Webhook</el-button>
          <span class="hint">告警投递失败后最多尝试 5 次。测试消息只发送一次，回执不明确时请先核对记录。</span>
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
              <el-button link type="success" size="small" :disabled="testingChannelId != null" :loading="testingChannelId === row.id" @click="runChannelTest(row)">测试发送</el-button>
              <el-button link type="primary" size="small" @click="openChannel(row)">编辑</el-button>
              <el-button link type="danger" size="small" @click="deleteChannel(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>

        <h4 style="margin:18px 0 8px">投递与业务回执记录</h4>
        <el-alert v-if="testFeedback" data-testid="test-feedback" :type="testFeedback.type"
          :title="testFeedback.text" show-icon style="margin-bottom:12px" @close="testFeedback = null" />
        <div class="row" style="margin-bottom:10px;display:flex;gap:8px;align-items:center">
          <el-select v-model="deliveryFilter.channelId" size="small" clearable placeholder="全部通道" style="width:160px" @change="resetAndLoadDeliveries">
            <el-option v-for="ch in channels" :key="ch.id" :label="ch.name" :value="ch.id" />
          </el-select>
          <el-select v-model="deliveryFilter.status" size="small" clearable placeholder="全部状态" style="width:140px" @change="resetAndLoadDeliveries">
            <el-option label="已送达" value="delivered" />
            <el-option label="重试中" value="retrying" />
            <el-option label="限流退避" value="rate_limited" />
            <el-option label="已耗尽" value="exhausted" />
            <el-option label="待核对" value="pending_verification" />
            <el-option label="已拒绝" value="rejected" />
          </el-select>
          <el-input v-model="deliveryFilter.testId" size="small" clearable placeholder="按测试编号查询 (TEST-...)" style="width:220px" @keyup.enter="resetAndLoadDeliveries" @clear="resetAndLoadDeliveries" />
          <el-button size="small" :loading="deliveriesLoading" @click="resetAndLoadDeliveries">查询</el-button>
          <el-button size="small" @click="showDeliveries()">全部记录</el-button>
          <span v-if="deliverySummary" class="hint">全部记录合计 · 送达 {{ deliverySummary.delivered || 0 }} · 重试中 {{ deliverySummary.retrying || 0 }} · 限流 {{ deliverySummary.rate_limited || 0 }} · 已耗尽 {{ deliverySummary.exhausted || 0 }} · 待核对 {{ deliverySummary.pending_verification || 0 }} · 已拒绝 {{ deliverySummary.rejected || 0 }}</span>
        </div>
        <el-alert v-if="deliveryError" type="error" :title="deliveryError" :closable="false" style="margin-bottom:8px" />
        <el-table v-else data-testid="delivery-table" :data="deliveries" v-loading="deliveriesLoading" stripe size="small">
          <el-table-column label="告警号 / 测试编号" min-width="180" show-overflow-tooltip>
            <template #default="{ row }">
              <el-tag v-if="row.delivery_kind === 'test'" size="small" type="info" effect="plain" style="margin-right:4px">测试</el-tag>
              <span class="mono">{{ row.alert_no }}</span>
            </template>
          </el-table-column>
          <el-table-column prop="channel_name" label="通道" width="120" show-overflow-tooltip />
          <el-table-column label="最近尝试" width="160">
            <template #default="{ row }">{{ fmtTime(row.attempted_at) }}</template>
          </el-table-column>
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
              <el-button v-if="row.delivery_kind !== 'test' && row.delivery_status !== 'delivered'" link type="primary" size="small" :disabled="retryingDeliveryId != null" :loading="retryingDeliveryId === row.id" @click="doRetryDelivery(row)">重新投递</el-button>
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
      <div v-if="!traceBatch" class="trace-search">
        <el-input v-model="traceCommand" clearable placeholder="单台主机的策略同步指令 ID" @keyup.enter="lookupTrace" @input="clearTrace" />
        <el-button type="primary" :disabled="!traceCommand.trim()" :loading="policyTraceLoading" @click="lookupTrace">反查批次</el-button>
      </div>
      <div v-if="policyTraceLoading" style="padding:12px 0">正在查询策略同步批次…</div>
      <el-alert v-else-if="policyTraceError" type="error" :title="policyTraceError" :closable="false" />
      <template v-else-if="policyTrace">
        <p style="font-size:12px;color:#475569;margin-top:0;overflow-wrap:anywhere">
          策略版本：<strong>{{ policyTrace.policyVersion || '—' }}</strong> · 批次编号：<span class="mono">{{ policyTrace.batchId || '—' }}</span>
          <span v-if="policyTrace.audit"> · 规则 {{ policyTrace.audit.target_id }} · 操作人 {{ policyTrace.audit.username || '—' }}</span>
        </p>
        <section v-if="compact" class="audit-cards">
          <p v-if="!policyTrace.commands?.length">未查到本批次的同步指令记录</p>
          <article v-for="row in policyTrace.commands" :key="row.cmd_id" class="audit-card">
            <header><strong>{{ row.hostname || row.agent_id }}</strong>
              <el-tag size="small" :type="commandStatusMeta(row.status).type">{{ commandStatusMeta(row.status).label }}</el-tag>
            </header>
            <div class="mono"><el-tag v-if="row.cmd_id === traceCommand.trim()" size="small">命中</el-tag> {{ row.cmd_id }}</div>
            <div>下发版本 {{ row.policy_version || '—' }} · {{ row.result_message || '暂无回执说明' }}</div>
          </article>
        </section>
        <el-table v-else :data="policyTrace.commands || []" stripe size="small" empty-text="未查到本批次的同步指令记录">
          <el-table-column label="主机" min-width="140" show-overflow-tooltip>
            <template #default="{ row }">{{ row.hostname || row.agent_id }}</template>
          </el-table-column>
          <el-table-column prop="cmd_id" label="同步指令 ID" min-width="180" show-overflow-tooltip>
            <template #default="{ row }"><el-tag v-if="row.cmd_id === traceCommand.trim()" size="small">命中</el-tag> <span class="mono">{{ row.cmd_id }}</span></template>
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

    <UpgradeTargets v-if="dispatchPkg && canDispatch" :pkg="dispatchPkg" @close="dispatchPkg=null" @created="onCreated" />
    <el-dialog v-if="isAdmin" v-model="uploadDlg" title="上传 Agent 升级包" width="min(500px,95vw)" :close-on-click-modal="false">
      <el-form label-position="top">
        <el-form-item label="目标版本"><el-input v-model.trim="upVersion" placeholder="须与 Agent version 输出一致" maxlength="32" /></el-form-item>
        <el-form-item label="目标平台">
          <el-select v-model="upPlatform">
            <el-option v-for="platform in ['linux-amd64','linux-arm64','windows-amd64']" :key="platform" :value="platform" />
          </el-select>
        </el-form-item>
        <el-form-item label="更新说明"><el-input v-model="upNotes" maxlength="300" placeholder="可选，说明变更和注意事项" /></el-form-item>
        <input ref="pkgFile" type="file" hidden @change="onPkgFile" />
        <p>请核对可信来源，只上传未压缩的 Agent 可执行文件（上限 128 MiB）。版本不一致会导致启动检查失败。上传后还需单独选择目标并确认下发。</p>
      </el-form>
      <template #footer><el-button type="primary" :loading="busy" :disabled="!upVersion || !upPlatform" @click="pkgFile.click()">选择文件并上传</el-button></template>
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
import { onBeforeUnmount, onMounted, ref } from 'vue'
import UserPanel from '../components/UserPanel.vue'
import ReportPanel from '../components/ReportPanel.vue'
import EvidencePanel from '../components/EvidencePanel.vue'
import ClusterPanel from '../components/ClusterPanel.vue'
import PlatformHealthPanel from '../components/PlatformHealthPanel.vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { getUser, fetchUpgradePackages, uploadUpgradePackage, fetchAgentVersions, fetchUpgradeBatches, fetchUpgradeBatchDetail, fetchAuditLogs, fetchPolicySyncTrace, fetchNotifyChannels, createNotifyChannel, updateNotifyChannel, removeNotifyChannel, testNotifyChannel, fetchNotifyDeliveries, retryNotifyDelivery } from '../api'
import { ACTION_LABELS, auditQuery, formatAuditAction, formatAuditTarget, formatBusinessOutcome, formatAuditHealthWarning, isCriticalAudit } from '../utils/auditLog'
import { parseTimestamp } from '../utils/hostTelemetry.js'
import { commandStatusMeta } from '../utils/hostOperations'
import UpgradeTargets from '../components/UpgradeTargets.vue'
import { upgradeOutcomeMeta } from '../utils/upgradeBatches'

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
const canDispatch = ['admin','operator'].includes(getUser()?.role)
const uploadDlg = ref(false), upNotes = ref('')
const loadedUpgrade = ref(false), loadingUpgrade = ref(false), upgradeError = ref(''), detailError = ref('')
function sumVersions(field) {
  if (!loadedUpgrade.value || versions.value.some(row => row[field] == null)) return '—'
  return versions.value.reduce((total, row) => total + Number(row[field]), 0)
}
const dispatchPkg = ref(null)
let batchRequest = 0, detailRequest = 0

const msg = (t, type = 'success') => ElMessage({ message: t, type, duration: 2200 })

async function loadUpgrade() {
  if (loadingUpgrade.value) return
  loadingUpgrade.value = true
  upgradeError.value = ''
  try {
    const [pkgs, vers] = await Promise.all([fetchUpgradePackages(), fetchAgentVersions()])
    packages.value = pkgs || []
    versions.value = (vers || []).map(v => ({ ...v, version:v.version || '未知', allOnline:Boolean(v.all_online) }))
    loadedUpgrade.value = true
  } catch (e) {
    upgradeError.value = e.message || '升级包和版本分布读取失败'
  } finally { loadingUpgrade.value = false }
}

async function loadUpgradeBatches() {
  const request = ++batchRequest
  batchesLoading.value = true
  batchesError.value = ''
  try {
    const data = await fetchUpgradeBatches(20)
    if (request !== batchRequest) return
    upgradeBatches.value = data || []
    batchesLoaded.value = true
  } catch (e) {
    if (request === batchRequest) batchesError.value = e?.message || '升级批次加载失败'
  } finally {
    if (request === batchRequest) batchesLoading.value = false
  }
}

function refreshBatch() {
  loadUpgrade()
  loadUpgradeBatches()
  openUpgradeBatch(selectedBatchId.value)
}

async function openUpgradeBatch(batchId) {
  if (!batchId) return
  const request = ++detailRequest
  detailError.value = ''
  batchDetailRows.value = []
  selectedBatchId.value = batchId
  batchDetailLoading.value = true
  try {
    const data = await fetchUpgradeBatchDetail(batchId)
    if (request === detailRequest) batchDetailRows.value = data || []
  } catch (e) {
    if (request === detailRequest) detailError.value = e?.message || '批次明细加载失败'
  } finally {
    if (request === detailRequest) batchDetailLoading.value = false
  }
}

function onPkgFile(e) {
  const file = e.target.files?.[0]
  e.target.value = ''
  if (!file || !isAdmin || busy.value) return
  if (!file.size || file.size > 128 * 1024 * 1024 || /\.(zip|gz|tar|tgz)$/i.test(file.name)) return msg('请选择 128 MiB 以内的未压缩 Agent 程序', 'warning')
  busy.value = true
  uploadUpgradePackage(file, upVersion.value, upPlatform.value, upNotes.value)
    .then((r) => { msg(`升级包 ${r?.version} 上传成功`); uploadDlg.value=false; upVersion.value=''; upNotes.value=''; loadUpgrade() })
    .catch((err) => msg(err?.message || '上传失败', 'error'))
    .finally(() => { busy.value = false })
}

function openDispatch(row) {
  if (canDispatch) dispatchPkg.value = row
}

async function onCreated(batchId) {
  await loadUpgradeBatches()
  if (batchId) await openUpgradeBatch(batchId)
}

/* ---- 审计 ---- */
const viewport = window.matchMedia('(max-width: 760px)')
const compact = ref(viewport.matches)
const updateViewport = () => { compact.value = viewport.matches }
onBeforeUnmount(() => viewport.removeEventListener('change', updateViewport))
const auditLogs = ref([])
const auditWarning = ref(null)
const emptyAuditFilter = () => ({ action: '', targetId: '', commandId: '', businessOk: null, criticalOnly: false })
const auditFilter = ref(emptyAuditFilter())
const auditLoading = ref(false), auditError = ref('')
const page = ref(1), total = ref(0)
let auditRequest = 0
let appliedAudit = {}

async function loadAudit(nextPage = page.value) {
  const request = ++auditRequest
  auditLoading.value = true
  auditError.value = ''
  auditLogs.value = []
  page.value = nextPage
  try {
    const data = await fetchAuditLogs(nextPage, 20, appliedAudit)
    if (request !== auditRequest) return
    if (!Array.isArray(data?.list)) throw new Error('审计记录格式异常')
    total.value = Number(data.total || 0)
    const lastPage = Math.max(1, Math.ceil(total.value / 20))
    if (nextPage > lastPage) return loadAudit(lastPage)
    auditWarning.value = formatAuditHealthWarning(data.health)
    auditLogs.value = data.list.map(l => ({
      id: l.id,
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
  } catch (e) {
    if (request === auditRequest) auditError.value = e.message || '审计记录查询失败'
  } finally {
    if (request === auditRequest) auditLoading.value = false
  }
}

function searchAudit() {
  appliedAudit = auditQuery(auditFilter.value)
  return loadAudit(1)
}

function resetAudit() {
  auditFilter.value = emptyAuditFilter()
  return searchAudit()
}

const policyTraceDlg = ref(false)
const policyTraceLoading = ref(false)
const policyTraceError = ref('')
const policyTrace = ref(null)
const traceCommand = ref(''), traceBatch = ref('')
let traceRequest = 0

function clearTrace() {
  ++traceRequest
  policyTraceLoading.value = false
  policyTraceError.value = ''
  policyTrace.value = null
}

function openPolicySyncTrace(batchId = '') {
  clearTrace()
  traceBatch.value = batchId
  traceCommand.value = ''
  policyTraceDlg.value = true
  if (batchId) lookupTrace()
}

async function lookupTrace() {
  const batchId = traceBatch.value
  const cmdId = traceCommand.value.trim()
  if ((!batchId && !cmdId) || policyTraceLoading.value) return
  clearTrace()
  const request = traceRequest
  policyTraceLoading.value = true
  try {
    const result = await fetchPolicySyncTrace({ batchId, cmdId })
    if (request !== traceRequest) return
    if ((batchId && result?.batchId !== batchId) || (cmdId && !result?.commands?.some(c => c.cmd_id === cmdId))) {
      throw new Error('未找到匹配的策略同步记录，请核对编号')
    }
    policyTrace.value = result
  } catch (e) {
    if (request === traceRequest) policyTraceError.value = e.message || '策略同步批次查询失败'
  } finally {
    if (request === traceRequest) policyTraceLoading.value = false
  }
}

const fmtTime = (iso) => {
  const d = parseTimestamp(iso)
  if (!d) return '—'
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
const testFeedback = ref(null)
let deliveryRequest = 0
const deliverySummary = ref(null)
const deliveryFilter = ref({ channelId: '', status: '', testId: '', page: 1, size: 20 })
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
  const request = ++deliveryRequest
  deliveriesLoading.value = true
  try {
    const res = await fetchNotifyDeliveries({
      channelId: deliveryFilter.value.channelId,
      status: deliveryFilter.value.status,
      testId: deliveryFilter.value.testId,
      page: deliveryFilter.value.page,
      size: deliveryFilter.value.size,
    })
    if (request !== deliveryRequest) return
    deliveries.value = res?.list || []
    deliveryTotal.value = Number(res?.total ?? deliveries.value.length)
    deliverySummary.value = res?.summary || { delivered: 0, retrying: 0, rate_limited: 0, exhausted: 0, pending_verification: 0, rejected: 0 }
    deliveryError.value = ''
  } catch (e) {
    if (request !== deliveryRequest) return
    deliveries.value = []
    deliverySummary.value = null
    deliveryTotal.value = 0
    deliveryError.value = e?.message || '投递记录加载失败'
  } finally {
    if (request === deliveryRequest) deliveriesLoading.value = false
  }
}

function showDeliveries(channelId = '', testId = '') {
  Object.assign(deliveryFilter.value, { channelId, testId, status: '', page: 1 })
  return loadDeliveries()
}

function resetAndLoadDeliveries() {
  deliveryFilter.value.page = 1
  loadDeliveries()
}

function onTabChange(name) {
  if (name === 'audit' && isAdmin) loadAudit()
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
  testFeedback.value = null
  let testId = ''
  try {
    const res = await testNotifyChannel(row.id, { recipientConfirmed: true, recipient: row.name })
    testId = res?.testId || ''
    const label = [row.name, testId].filter(Boolean).join(' · ')
    if (res?.verificationRequired || res?.deliveryStatus === 'pending_verification') {
      const reason = res.receiptPersisted === false ? '回执保存失败' : '未取得有效回执'
      testFeedback.value = { type: 'warning', text: `${label} · ${reason}，请先与接收方核对，避免重复发送。` }
    } else if (res?.accepted) {
      testFeedback.value = { type: 'success', text: `${label} · 已送达（HTTP ${res.httpStatus} / 回执码 ${res.receiptCode || 'OK'}）` }
    } else {
      const state = res?.rateLimited ? '已限流' : '已拒绝'
      testFeedback.value = { type: 'error', text: `${label} · ${state}（${res?.receiptCode || res?.error || '未知原因'}）` }
    }
  } catch (e) {
    testFeedback.value = { type: 'error', text: `${row.name} · ${e?.message || '通道测试请求异常'}。请先按时间和操作人核对本通道的记录。` }
  } finally {
    await showDeliveries(row.id, testId)
    testingChannelId.value = null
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

onMounted(() => {
  viewport.addEventListener('change', updateViewport)
  loadUpgrade()
  loadChannels()
})
</script>

<style scoped>
.upgrade-head { display:flex; align-items:center; gap:10px; flex-wrap:wrap; margin:8px 0 18px; }
.upgrade-head div { flex:1 1 310px; }
.upgrade-head p,.upgrade-note,.upgrade-stats span { color:#59727e; font-size:13px; line-height:1.7; }
.upgrade-head h3 { margin:0 0 4px; }
.upgrade-stats { display:grid; grid-template-columns:repeat(4,1fr); gap:10px; }
.upgrade-stats div { padding:14px; background:#f1f7f8; border-radius:9px; }
.upgrade-stats b { display:block; color:#145951; font-size:24px; }
.upgrade-note { margin:12px 0; }
@media(max-width:680px){ .upgrade-stats { grid-template-columns:repeat(2,1fr); } }
.audit-filters { display:grid; grid-template-columns:minmax(180px,1.3fr) repeat(2,minmax(144px,1fr)) 118px auto auto; gap:10px; align-items:center; margin-bottom:14px; }
.audit-cards { min-height:80px; font-size:13px; color:#526773; }
.audit-card { display:grid; gap:7px; padding:12px; margin-bottom:10px; border:1px solid #dde8ea; border-radius:8px; line-height:1.55; overflow-wrap:anywhere; }
.audit-card header { display:flex; gap:6px; align-items:center; justify-content:space-between; flex-wrap:wrap; color:#152b38; }
.audit-card b { color:#a34819; font-size:12px; }
.audit-card .el-button { justify-self:start; }
.audit-card summary { cursor:pointer; }
.audit-pages,.trace-search { display:flex; flex-wrap:wrap; gap:8px; margin:12px 0; }
.trace-search .el-input { flex:1 1 210px; }
@media(max-width:1250px){ .audit-filters { grid-template-columns:repeat(3,minmax(0,1fr)); } }
@media(max-width:840px){ .audit-filters { grid-template-columns:repeat(2,minmax(0,1fr)); } }
@media(max-width:500px){ .audit-filters { grid-template-columns:1fr; } }
.row { flex-wrap: wrap }
.hint { font-size: 12px; color: #94a3b8 }
.mono { font-family: ui-monospace, Consolas, monospace; font-size: 12px }
</style>
