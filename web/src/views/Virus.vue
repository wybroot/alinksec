<template>
  <div>
    <el-alert v-if="loadError || tabError" :title="loadError || tabError" type="error" :closable="false" show-icon style="margin-bottom:12px" />
    <header class="page-intro">
      <div><h1>病毒查杀</h1><p>核对特征库和主机同步状态，再选择引擎和扫描范围。</p></div>
      <div class="page-actions">
        <el-button @click="loadFindings(false)">刷新概况</el-button>
        <el-button @click="$router.push('/libraries')">安全库管理</el-button>
        <el-button v-if="canWrite" type="primary" :loading="importing" @click="pickFile">导入特征包</el-button>
      </div>
    </header>
    <section class="panel data-strip">
      <div><span>待处置</span><b :style="stats.todo > 0 ? 'color:#ba401f' : ''">{{ stats.todo }}</b></div>
      <div><span>近 30 日检出</span><b>{{ stats.findings30d }}</b></div>
      <div><span>已隔离或删除</span><b>{{ stats.quarantined }}</b></div>
      <div><span>在线主机已同步</span><b>{{ db.distribution?.synced ?? '—' }} <small>/ {{ db.distribution?.online ?? '—' }} 台</small></b></div>
    </section>
    <div class="grid-2eq">
      <div class="panel">
        <div class="toolbar">
          <h4>内置特征库</h4>
          <el-button link type="primary" @click="syncVisible = true">同步明细</el-button>
          <el-tag v-if="db.usable != null" :type="db.usable ? 'success' : 'warning'">{{ db.usable ? '有可用特征' : '暂无有效特征' }}</el-tag>
          <div class="spacer"></div>
          <el-button v-if="canWrite" size="small" plain :disabled="!db.usable || importing" :loading="pushing" @click="pushDb">推送全部 Agent</el-button>
        </div>
        <div class="version">{{ db.version }} <small>{{ db.updated }}</small></div>
        <p class="counts">哈希 {{ db.hashCount }} 条　内部规则 {{ db.ruleCount }} 条　在线未报版本 {{ db.distribution?.missing ?? '—' }} 台</p>
        <p v-if="db.usable === false" class="notice">内置扫描暂不可用。请导入可信特征，或选择主机上已就绪的 ClamAV、原生 YARA。<el-button link type="primary" @click="$router.push('/libraries')">前往补充特征 →</el-button></p>
        <p class="coverage-note">TXT 追加 SHA256（每行一个，最多 4 MiB），ZIP 替换人工特征。有效库变更后自动推送。</p>
        <input ref="fileInput" type="file" accept=".zip,.txt" hidden @change="onFileChange" />
      </div>
      <div class="panel">
        <h4>发起扫描</h4>
        <div v-if="canWrite" style="display:flex;flex-wrap:wrap;gap:10px;margin-bottom:10px">
          <el-button type="primary" @click="openScan(1)">快速扫描</el-button>
          <el-button type="warning" plain @click="openScan(2)">全盘扫描</el-button>
          <el-button plain @click="openScan(3)">自定义路径</el-button>
        </div>
        <p class="coverage-note">扫描有时间、文件数和读取总量上限。SHA256 检查不超过 500 MiB 的普通文件；内部规则只检查符合规则范围文件的前 2 MiB，不解包压缩档案。符号链接、特殊文件、虚拟文件系统和 Agent 自身工作目录被排除。零检出不代表安全。</p>
      </div>
    </div>
    <div class="panel task-panel">
      <el-tabs v-model="tab">
        <el-tab-pane label="检出处置" name="findings">
          <div v-if="activeHost" class="host-filter">
            <span>仅查看主机 <strong>{{ activeHost }}</strong> 的全部任务和其他来源检出，顶部统计仍为全平台。</span>
            <el-button link type="primary" @click="filterHost('')">查看全部主机</el-button>
          </div>
          <div class="toolbar">
            <el-input v-model="findingHost" placeholder="完整 Agent ID" style="width:205px" clearable @keyup.enter="filterHost(findingHost)" @clear="filterHost('')" />
            <el-button @click="filterHost(findingHost)">筛选主机</el-button>
            <el-select v-model="statusFilter" placeholder="处置状态" clearable style="width:130px" @change="showHostFindings">
              <el-option label="待处置" value="0" /><el-option label="已隔离" value="1" /><el-option label="已删除" value="2" /><el-option label="已恢复" value="3" /></el-select>
            <div class="spacer"></div>
            <el-button v-if="canWrite" type="danger" plain :disabled="!canBatch('todo')" @click="act(selIds(), 'quarantine')">批量隔离（{{ selFindings.length }}）</el-button>
            <el-button v-if="canWrite" type="danger" plain :disabled="!canBatch('todo')" @click="act(selIds(), 'delete')">批量删除</el-button>
            <el-button v-if="canWrite" plain :disabled="!selFindings.length || selFindings.length > 32 || selFindings.some(f => f.pending)" @click="act(selIds(), 'whitelist')">批量加白</el-button>
          </div>
          <el-alert v-if="loadError" title="无法确认当前条件下的检出记录，请刷新概况重试" type="warning" :closable="false" />
          <el-table v-else v-loading="findingsLoading" :data="findings" empty-text="当前条件下暂无检出记录" stripe @selection-change="s => selFindings = s">
            <el-table-column type="selection" width="42" />
            <el-table-column label="文件路径" min-width="230">
              <template #default="{ row }">
                <span class="mono">{{ row.path }}</span>
                <div v-if="row.sha256" class="mono digest">{{ row.sha256 }}</div>
                <div v-if="row.quarantineId" class="digest">隔离编号：{{ row.quarantineId }}</div>
              </template>
            </el-table-column>
            <el-table-column prop="name" label="检出名" width="200" />
            <el-table-column label="引擎" width="90">
              <template #default="{ row }"><el-tag size="small" effect="plain" type="info">{{ row.engine }}</el-tag></template>
            </el-table-column>
            <el-table-column label="级别" width="80">
              <template #default="{ row }"><el-tag size="small" :type="sevType(row.sev)" :effect="row.sev === 'critical' ? 'dark' : 'light'">{{ sevLabel(row.sev) }}</el-tag></template>
            </el-table-column>
            <el-table-column label="主机 / 任务" min-width="150">
              <template #default="{ row }">
                <el-button link type="primary" @click="filterHost(row.agentId)">{{ row.host }}</el-button>
                <div class="digest" v-if="row.host !== row.agentId">{{ row.agentId }}</div>
                <div v-if="row.taskId" class="digest">任务 #{{ row.taskId }}</div>
              </template>
            </el-table-column>
            <el-table-column label="状态" width="180">
              <template #default="{ row }">
                <el-tag size="small" :type="statusTag(row.status).type" effect="plain">{{ statusTag(row.status).label }}</el-tag>
                <div v-if="row.pending">处置待确认</div>
                <div v-if="['failed','timeout'].includes(row.lastActionState)" class="action-failure">{{ row.lastActionState === 'timeout' ? '处置超时，结果未确认' : '处置失败，请查看历史' }}</div>
                <div v-if="row.whitelisted">当前哈希已加白</div>
                <div v-if="row.actionError" class="action-failure">文件处置未完成：{{ row.actionError }}</div>
              </template>
            </el-table-column>
            <el-table-column prop="time" label="发现时间" width="120" />
            <el-table-column label="操作" width="180" fixed="right">
              <template #default="{ row }">
                <el-button link size="small" @click="showHistory(row)">处置历史</el-button>
                <template v-if="canWrite && !row.pending && row.executionSupported && row.status === 'todo'">
                  <el-button v-if="!row.quarantineId" link type="danger" size="small" @click="act([row.id], 'quarantine')">隔离</el-button>
                  <el-button v-else link type="success" size="small" @click="act([row.id], 'restore')">复核恢复</el-button>
                  <el-button link type="danger" size="small" @click="act([row.id], 'delete')">删除</el-button>
                  <el-button link size="small" @click="act([row.id], 'whitelist')">加白</el-button>
                </template>
                <template v-else-if="canWrite && !row.pending && row.executionSupported && row.status === 'quarantined' && row.quarantineId">
                  <el-button link type="success" size="small" @click="act([row.id], 'restore')">恢复</el-button>
                  <el-button link type="danger" size="small" @click="act([row.id], 'delete')">删除</el-button>
                </template>
                <span v-else style="font-size:12px;color:#94a3b8">—</span>
              </template>
            </el-table-column>
          </el-table>
          <el-pagination v-if="findingsTotal > 0" v-model:current-page="findingsPage" :page-size="findingsSize" :total="findingsTotal" layout="total, prev, pager, next" style="margin-top:12px" @current-change="() => loadFindings(false)" />
        </el-tab-pane>

        <el-tab-pane label="扫描任务" name="tasks">
          <div class="toolbar">
            <span class="coverage-note">执行中的任务每 5 秒刷新。请打开逐主机证据核对未覆盖范围。</span>
            <div class="spacer"></div><el-button :loading="tasksLoading" @click="loadTasks">刷新任务</el-button>
          </div>
          <el-table v-if="!tabError" v-loading="tasksLoading" :data="tasks" empty-text="尚无扫描任务" stripe>
            <el-table-column prop="taskNo" label="任务号" width="180"><template #default="{ row }"><span class="mono">{{ row.taskNo }}</span></template></el-table-column>
            <el-table-column label="任务名" min-width="160">
              <template #default="{ row }">{{ row.name }}<div class="digest">任务 #{{ row.id }}</div></template>
            </el-table-column>
            <el-table-column label="引擎" width="100"><template #default="{ row }">{{ engineLabel(row.engine) }}</template></el-table-column>
            <el-table-column label="模式" width="90">
              <template #default="{ row }">
                <el-tag size="small" effect="plain" :type="row.mode === 2 ? 'warning' : row.mode === 3 ? 'primary' : 'success'">{{ modeLabel(row.mode) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="进度" width="180">
              <template #default="{ row }"><el-progress :percentage="row.progress" :status="row.status === 3 ? 'exception' : row.status === 2 ? 'success' : undefined" /></template>
            </el-table-column>
            <el-table-column label="检出" width="70">
              <template #default="{ row }"><span :style="row.findings > 0 ? 'color:#dc2626;font-weight:600' : ''">{{ row.findings }}</span></template>
            </el-table-column>
            <el-table-column label="状态" width="90">
              <template #default="{ row }">
                <el-tag size="small" effect="plain" :type="row.status === 2 ? 'success' : row.status === 3 ? 'danger' : 'primary'">{{ taskStatusLabel(row.status) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="createdAt" label="创建时间" width="120" />
            <el-table-column label="覆盖与证据" width="150" fixed="right"><template #default="{ row }"><el-button link type="primary" @click="showEvidence(row)">逐主机证据</el-button><div>{{ row.completeHosts }}/{{ row.totalHosts }} 台完成</div></template></el-table-column>
          </el-table>
          <el-pagination v-if="tasksTotal > 0" v-model:current-page="tasksPage" :page-size="tasksSize" :total="tasksTotal" layout="total, prev, pager, next" style="margin-top:12px" @current-change="loadTasks" />
        </el-tab-pane>

        <el-tab-pane label="白名单" name="whitelist">
          <div class="toolbar">
            <span class="coverage-note">哈希按内容放行，路径放行该目录及子路径。Agent 收到策略后应用；已有检出和处置证据保留，加白不自动恢复隔离文件。</span>
            <div class="spacer"></div>
            <el-button v-if="canWrite" type="primary" plain @click="wlDlg = true">新增白名单</el-button>
          </div>
          <el-table :data="whitelist" empty-text="尚未添加白名单" stripe>
            <el-table-column label="类型" width="90">
              <template #default="{ row }"><el-tag size="small" effect="plain" :type="row.type === 'hash' ? 'info' : 'primary'">{{ row.type === 'hash' ? '哈希' : '路径' }}</el-tag></template>
            </el-table-column>
            <el-table-column label="内容" min-width="260"><template #default="{ row }"><span class="mono">{{ row.value }}</span></template></el-table-column>
            <el-table-column prop="remark" label="备注" min-width="180" />
            <el-table-column prop="createdAt" label="创建时间" width="120" />
            <el-table-column label="操作" width="90" fixed="right">
              <template #default="{ row }">
                <el-button v-if="canWrite" link type="danger" size="small" @click="removeWl(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-tab-pane>
      </el-tabs>
    </div>
    <div class="panel task-panel">
      <h4>周期病毒检测</h4>
      <div class="toolbar">
        <el-switch v-model="realtime.enabled" :disabled="!canWrite || db.usable == null || realtime.saving" active-text="启用" />
        <el-select v-model="realtime.action" :disabled="!canWrite || db.usable == null || realtime.saving" style="width:150px"><el-option label="仅告警" value="alert_only" /><el-option label="检出后隔离" value="quarantine" /></el-select>
        <el-button v-if="canWrite" type="primary" :disabled="db.usable == null" :loading="realtime.saving" @click="saveRealtime">保存周期策略</el-button>
      </div>
      <p class="coverage-note">独立于勒索诱饵开关，支持文件事件监控的 Agent 根据原生事件检查新增或修改文件，并周期补查。监听覆盖、积压和中断请查看实时防护页；短暂文件和超出预算的内容可能未检查。策略收到后生效，离线和旧 Agent 不保证已切换。</p>
    </div>
    <div class="grid-2eq"><ClamavStatus /><YaraStatus /></div>
  </div>

  <SignatureHosts v-model="syncVisible" :version="db.version" />
  <!-- 发起扫描对话框 -->
  <el-dialog v-model="scanDlg" :title="'发起' + modeLabel(scanForm.mode) + '扫描'" width="min(560px, calc(100vw - 24px))">
    <el-form label-width="96px">
      <el-form-item label="任务名称"><el-input v-model.trim="scanForm.name" maxlength="128" show-word-limit placeholder="选填，便于追踪扫描结果" /></el-form-item>
      <el-form-item label="扫描引擎"><el-select v-model="scanForm.engine" @change="changeEngine" style="width:100%"><el-option label="内置特征库" value="builtin" /><el-option label="ClamAV" value="clamav" /><el-option label="原生 YARA" value="yara" /></el-select></el-form-item>
      <el-alert v-if="scanForm.engine === 'builtin' && !db.usable" :closable="false" type="warning" title="无可用内置特征或读取失败，请先核对特征库，或切换到已就绪的独立引擎。" />
      <p v-if="scanForm.engine === 'yara'" class="coverage-note">仅可选择原生 YARA 就绪的主机；单文件最多 20 MiB，不解包压缩内容。任务固定每台主机的原生版本及规则源码 SHA256，提交时重新检查状态。</p>
      <p v-if="scanForm.engine === 'clamav'" class="coverage-note">仅可选择 ClamAV 就绪的主机；单文件最多 20 MiB，压缩内容受引擎配置限制。引擎状态在提交时重新检查。</p>
      <el-alert v-if="engineError && scanForm.engine !== 'builtin'" :title="engineError" type="error" :closable="false"><el-button size="small" @click="changeEngine">重试</el-button></el-alert>
      <el-form-item label="目标主机">
        <el-select v-model="scanForm.agentIds" multiple :multiple-limit="500" filterable placeholder="选择主机（可多选）" style="width:100%">
          <el-option v-for="a in agents" :key="a.id" :label="a.name + '（' + a.ip + '）' + (eligible(a) ? '' : scanForm.engine !== 'builtin' ? ' · ' + engineLabel(scanForm.engine) + ' 未就绪' : !db.usable ? ' · 无可用特征' : ' · 需更新 Agent')" :value="a.id" :disabled="!eligible(a)" />
        </el-select>
      </el-form-item>
      <el-form-item label="扫描模式">
        <el-radio-group v-model="scanForm.mode">
          <el-radio-button :value="1">快速</el-radio-button>
          <el-radio-button :value="2">全盘</el-radio-button>
          <el-radio-button :value="3">自定义</el-radio-button>
        </el-radio-group>
      </el-form-item>
      <el-form-item v-if="scanForm.mode === 3" label="扫描路径">
        <el-input v-model="scanForm.pathsText" type="textarea" :rows="3" placeholder="每行一个绝对路径，如 /tmp 或 D:\home" />
      </el-form-item>
      <el-alert v-if="scanForm.mode === 2" type="warning" :closable="false" show-icon
        title="扫描源文件读取限速 10 MiB/s，隔离另有验证和复制开销；最多执行 2 小时，建议在维护窗口执行" />
      <el-alert v-else type="info" :closable="false" show-icon
        title="扫描在 Agent 后台执行，结果实时上报；检出默认自动隔离" />
    </el-form>
    <template #footer>
      <el-button @click="scanDlg = false">取消</el-button>
      <el-button type="primary" :loading="scanSubmitting || engineLoading" :disabled="scanForm.engine === 'builtin' ? !db.usable : !!engineError" @click="submitScan">开始扫描</el-button>
    </template>
  </el-dialog>

  <!-- 新增白名单对话框 -->
  <el-dialog v-model="wlDlg" title="新增白名单" width="min(520px, calc(100vw - 24px))">
    <el-form label-width="96px">
      <el-form-item label="类型">
        <el-radio-group v-model="wlForm.type">
          <el-radio-button value="hash">哈希（SHA256）</el-radio-button>
          <el-radio-button value="path">路径</el-radio-button>
        </el-radio-group>
      </el-form-item>
      <el-form-item :label="wlForm.type === 'hash' ? 'SHA256' : '路径'">
        <el-input v-model="wlForm.value" :placeholder="wlForm.type === 'hash' ? '64 位十六进制 SHA256' : '如 /opt/business/bin'" />
      </el-form-item>
      <el-form-item label="备注">
        <el-input v-model="wlForm.remark" placeholder="选填，如业务自研程序误报" />
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="wlDlg = false">取消</el-button>
      <el-button type="primary" :loading="wlSubmitting" @click="submitWl">保存</el-button>
    </template>
  </el-dialog>

  <el-dialog v-model="detail.visible" @close="detail.serial++" :title="detail.kind === 'evidence' ? '逐主机扫描证据' : '文件处置历史'" width="min(860px, calc(100vw - 24px))">
    <div class="toolbar receipt-toolbar">
      <strong v-if="detail.task">#{{ detail.id }} · {{ detail.task.name }}</strong>
      <span v-else>检出记录 #{{ detail.id }}</span>
      <el-button :loading="detail.loading" @click="refreshDetail">刷新回执</el-button>
    </div>
    <p v-if="detail.task" class="coverage-note">{{ detail.task.budget }}</p>
    <el-alert v-if="detail.error" :title="detail.error" type="error" :closable="false" />
    <p v-else-if="detail.loading && !detail.rows.length">正在读取证据…</p>
    <template v-else-if="detail.kind === 'evidence'">
      <p class="coverage-note">完成仅表示声明范围内的扫描结束。未检查、读取错误和预算限制请逐项核对；迟到回报保留原任务状态。</p>
      <el-alert v-if="detail.task?.totalHosts > 0 && detail.rows.length !== detail.task.totalHosts"
        :title="'任务记录 ' + detail.task.totalHosts + ' 台，实际返回 ' + detail.rows.length + ' 台，请刷新任务和回执核对。'" type="warning" :closable="false" />
      <div v-if="detail.rows.length" class="toolbar receipt-toolbar">
        <el-input v-model="evidenceHost" placeholder="按 Agent ID 搜索回执" clearable style="width:205px" />
        <el-checkbox v-model="attentionOnly">仅未完成或迟到</el-checkbox>
        <el-checkbox v-model="limitedOnly">仅覆盖受限或证据异常（{{ limitedCount }}）</el-checkbox>
        <span>已显示 {{ visibleEvidence.length }} / {{ detail.rows.length }} 台</span>
      </div>
      <p v-if="detail.rows.length && !visibleEvidence.length">没有符合条件的回执</p>
      <div v-for="item in visibleEvidence" :key="item.agent_id" class="evidence-item">
        <strong>{{ item.agent_id }}</strong> · {{ evidenceLabel(item.state) }} <el-tag v-if="Number(item.late) === 1" size="small" type="warning">迟到证据</el-tag>
        <el-button v-if="item.agent_id" link type="primary" @click="filterHost(item.agent_id)">查看该主机全部检出</el-button>
        <p v-if="evidenceWarnings(item).length" class="notice">{{ evidenceWarnings(item).join(' · ') }}</p>
        <p class="digest">回报时间 {{ fmt(item.received_at) }}</p>
        <p class="digest">固定版本：{{ item.expected_engine_version || '旧任务未记录' }}</p>
        <template v-if="item.evidence && typeof item.evidence === 'object'">
          <p v-if="item.evidence.coverage" class="digest">Agent 声明范围 · {{ item.evidence.coverage }}</p>
          <p>已扫描 {{ item.evidence.files_scanned ?? '—' }}，跳过 {{ item.evidence.files_skipped ?? '—' }}，失败 {{ item.evidence.files_failed ?? '—' }}；读取 {{ item.evidence.bytes_read ?? '—' }} 字节。</p>
          <p v-if="item.evidence.budget_exhausted" class="action-failure">达到扫描预算，部分范围未覆盖</p>
          <p class="digest">{{ engineLabel(item.evidence.scan_engine || 'builtin') }} · 执行版本 {{ item.evidence.db_version || '未报告' }}；证据摘要 {{ item.evidence_sha256 || '未收到回报' }}</p>
          <p v-if="item.evidence.error" class="action-failure">{{ item.evidence.error }}</p>
          <p v-for="(issue, index) in item.evidence.issues || []" :key="index" class="digest">{{ issue.path || '任务范围' }}：{{ issueLabel(issue.code) }}</p>
        </template>
      </div>
      <el-empty v-if="!detail.rows.length" description="此任务没有可复核的逐主机证据，旧任务覆盖未知" />
    </template>
    <template v-else>
      <p class="coverage-note">状态按每个文件的回执更新。失败或超时保留上次确认状态，可能已有部分本机操作；复核后再重试。</p>
      <div v-for="item in detail.rows" :key="item.id" class="evidence-item">
        <strong>{{ actionLabel(item.action) }}</strong> · {{ actionStateLabel(item.state) }} · {{ item.username || item.actor || '系统' }}
        <p>{{ fmt(item.created_at) }} <span v-if="item.finished_at">→ {{ fmt(item.finished_at) }}</span></p>
        <p v-if="item.error" class="action-failure">{{ item.error }}</p>
        <p v-if="item.evidence" class="digest">首次检出：{{ item.evidence.source }}；SHA256 {{ item.evidence.sha256 }}；隔离编号 {{ item.evidence.quarantine_id || '未隔离' }}</p>
        <p v-if="item.evidence?.engine === 'yara'" class="digest">原生 YARA：{{ item.evidence.engine_version || item.evidence.db_version }}；命中规则：{{ item.evidence.matched_rules?.join('、') || '未报告' }}</p>
        <p v-if="item.request_evidence" class="digest">操作对象：{{ item.request_evidence.path }}；SHA256 {{ item.request_evidence.sha256 }}；请求隔离编号 {{ item.request_evidence.quarantine_id || '无' }}</p>
        <p v-if="item.receipt?.target?.quarantine_id" class="digest">回执隔离编号 {{ item.receipt.target.quarantine_id }}</p>
      </div>
      <el-empty v-if="!detail.rows.length" description="此记录没有可复核的处置历史，旧文件状态未知" />
    </template>
  </el-dialog>
</template>

<script setup>
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import SignatureHosts from '../components/SignatureHosts.vue'
import { scanBudgetLabel, reviewEvidence, evidenceWarnings } from '../utils/scanReview'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  fetchVirus, fetchVirusStats, fetchVirusTasks, fetchVirusWhitelist, createVirusTask, virusAct,
  pushVirusDb, addVirusWhitelist, removeVirusWhitelist, fetchAgentsForSelect,
  fetchClamavStatus, fetchYaraStatus, getUser, fetchVirusTaskEvidence, fetchVirusActionHistory, updateVirusRealtime,
} from '../api'
import { confirmSignatureImport } from '../utils/signatureImport'
import ClamavStatus from '../components/ClamavStatus.vue'
import YaraStatus from '../components/YaraStatus.vue'
import { yaraIssueLabel } from '../utils/yara'
import { clamavIssueLabel } from '../utils/clamav'
import { sevType, sevLabel } from '../utils/format'

const tab = ref('findings')
const role = getUser()?.role ?? getUser()?.roleName
const canWrite = role === 'admin' || role === 'operator'
const loadError = ref(''), tabError = ref('')
const policyLoaded = ref(false)
const realtime = reactive({ enabled: false, action: 'quarantine', saving: false })
const route = useRoute(), router = useRouter()
const activeHost = computed(() => typeof route.query.agentId === 'string' ? route.query.agentId.trim() : '')
const findingHost = ref(activeHost.value)
const findingsLoading = ref(false), tasksLoading = ref(false)
const evidenceHost = ref(''), attentionOnly = ref(false)
const syncVisible = ref(false), limitedOnly = ref(false)
const limitedCount = computed(() => detail.rows.filter(row => evidenceWarnings(row).length).length)
const visibleEvidence = computed(() => reviewEvidence(detail.rows, evidenceHost.value, attentionOnly.value)
  .filter(row => !limitedOnly.value || evidenceWarnings(row).length))
const detail = reactive({ visible: false, id: null, task: null, kind: '', loading: false, rows: [], error: '', serial: 0 })
const db = reactive({ version: '—', updated: '—', hashCount: '—', ruleCount: '—' })
const stats = reactive({ findings30d: '—', quarantined: '—', todo: '—' })
const findings = ref([])
const findingsPage = ref(1)
const findingsSize = 20
const findingsTotal = ref(0)
const selFindings = ref([])
const statusFilter = ref('')
const tasks = ref([])
const tasksPage = ref(1)
const tasksSize = 20
const tasksTotal = ref(0)
const whitelist = ref([])
const agents = ref([])
const engineReady = ref(new Set())
const engineLoading = ref(false), engineError = ref('')
let engineSerial = 0
const engineLabel = engine => ({ clamav: 'ClamAV', yara: '原生 YARA' }[engine] || '内置特征库')
const eligible = a => a.virusExecutionContract === 2 && (scanForm.value.engine === 'builtin' ? db.usable : engineReady.value.has(a.id))

const scanDlg = ref(false)
const scanSubmitting = ref(false)
const scanForm = ref({ agentIds: [], mode: 1, pathsText: '', engine: 'builtin' })

const wlDlg = ref(false)
const wlSubmitting = ref(false)
const wlForm = ref({ type: 'hash', value: '', remark: '' })

const fileInput = ref(null)
const importing = ref(false)
const pushing = ref(false)

const msg = t => ElMessage({ message: t, type: 'success', duration: 1800 })

const selIds = () => selFindings.value.map(f => f.id)
const canBatch = (st) => selFindings.value.length && selFindings.value.length <= 32 && selFindings.value.every(f => f.status === st && !f.pending && f.executionSupported)

const statusTag = (s) => ({
  todo: { type: 'danger', label: '待处置' },
  quarantined: { type: 'success', label: '已隔离' },
  deleted: { type: 'info', label: '已删除' },
  restored: { type: 'info', label: '已恢复' },
  whitelisted: { type: 'info', label: '旧加白，文件状态未知' },
}[s] || { type: 'info', label: s })

const modeLabel = (m) => ({ 1: '快速', 2: '全盘', 3: '自定义' }[m] || '未知')
const taskStatusLabel = (s) => ({ 1: '执行中', 2: '限定范围完成', 3: '未完整完成' }[s] || '覆盖未知')
const evidenceLabel = s => ({ pending: '待回报', complete: '限定范围完成', partial: '部分覆盖', failed: '失败', timeout: '超时' }[s] || '覆盖未知')
const actionLabel = s => ({ quarantine: '隔离', quarantined: '自动隔离', alert_only: '检出告警', delete: '删除', restore: '恢复', whitelist: '加白' }[s] || s)
const actionStateLabel = s => ({ observed: '首次检出证据', pending: '待确认', succeeded: '已确认成功', failed: '失败', timeout: '超时，结果未确认', committed: '策略已保存' }[s] || s)
const issueLabel = s => typeof s !== 'string' ? '未知原因' : ({ unreadable: '无法读取', root_unavailable: '扫描路径不可用', read_failed_or_changed: '读取失败或文件发生变化', budget_exhausted: '达到扫描预算', no_signatures: '没有有效特征', signature_version_changed: '特征库版本已变化', depth_limit: '目录深度超过上限', oversize: '文件超过大小上限', report_path_limit: '路径超过报告长度上限', rule_prefix_truncated: '仅检查文件前 2MiB（尾部未做内置规则匹配）', rule_size_limit: '超过内置规则 50MiB 上限（仅完成 SHA-256 校验）', archive_not_expanded: '压缩归档未展开内部文件（仅检查归档文件本身）' }[s] || (s.startsWith('yara_') ? yaraIssueLabel(s) : clamavIssueLabel(s)))

const fmt = (iso) => iso ? String(iso).replace('T', ' ').slice(0, 16) : '—'

/* ---------- 数据加载 ---------- */

let findingsGen = 0
let tasksGen = 0

const loadFindings = async (refreshPolicy = true) => {
  const gen = ++findingsGen
  findingsLoading.value = true
  try {
    const res = await fetchVirus(statusFilter.value, { page: findingsPage.value, size: findingsSize, agentId: activeHost.value })
    if (gen !== findingsGen) return
    Object.assign(db, res.db)
    Object.assign(stats, res.stats)
    findings.value = res.findings
    findingsTotal.value = Number(res.findingsTotal ?? res.findings.length)
    selFindings.value = []
    if (refreshPolicy === true || !policyLoaded.value) {
      policyLoaded.value = true
      realtime.enabled = Number(res.stats.realtime.realtime_enabled) === 1
      realtime.action = res.stats.realtime.realtime_action || 'quarantine'
    }
    loadError.value = ''
  } catch (e) {
    if (gen !== findingsGen) return
    Object.assign(db, { usable: null, distribution: null, version: '—', updated: '—', hashCount: '—', ruleCount: '—' })
    Object.assign(stats, { findings30d: '—', quarantined: '—', todo: '—' })
    selFindings.value = []
    findings.value = []
    findingsTotal.value = 0
    loadError.value = e?.message || '读取检测数据失败'
  } finally {
    if (gen === findingsGen) findingsLoading.value = false
  }
}

function filterHost(id) {
  const agentId = String(id || '').trim()
  detail.visible = false
  statusFilter.value = ''
  findingHost.value = agentId
  if (agentId === activeHost.value) {
    showHostFindings()
  } else {
    router.replace({ query: { ...route.query, agentId: agentId || undefined } })
  }
}

watch(activeHost, id => {
  findingHost.value = id
  showHostFindings()
})

function showHostFindings() {
  ++findingsGen
  selFindings.value = []
  findings.value = []
  findingsPage.value = 1
  if (tab.value === 'findings') loadFindings(false)
  else tab.value = 'findings'
}

const loadTasks = async () => {
  const gen = ++tasksGen
  tasksLoading.value = true
  try {
    const data = await fetchVirusTasks(tasksPage.value, tasksSize)
    if (gen !== tasksGen) return
    if (!Array.isArray(data?.list)) throw new Error('扫描任务列表格式异常')
    const list = data.list
    tasksTotal.value = Number(data?.total ?? list.length)
    tasks.value = list.map(t => ({
      id: t.id, totalHosts: Number(t.total_hosts || 0), completeHosts: Number(t.complete_hosts || 0),
      taskNo: t.task_no, budget: scanBudgetLabel(t.scope),
      name: t.name,
      mode: Number(t.mode), engine: t.scan_engine || 'builtin',
      progress: Number(t.progress || 0),
      findings: Number(t.findings || 0),
      status: Number(t.status),
      createdAt: fmt(t.created_at),
    }))
    tabError.value = ''
  } catch (e) { if (gen === tasksGen) tabError.value = e?.message || '读取任务失败' }
  finally { if (gen === tasksGen) tasksLoading.value = false }
}

const loadWhitelist = async () => {
  try {
    const list = await fetchVirusWhitelist()
    whitelist.value = (list || []).map(w => ({
      id: w.id, type: w.type, value: w.value, remark: w.remark || '', createdAt: fmt(w.created_at),
    }))
  } catch (e) { if (tab.value === 'whitelist') tabError.value = e?.message || '读取白名单失败' }
}

watch(tab, name => {
  ++tasksGen
  tasksLoading.value = false
  tabError.value = ''
  if (name === 'tasks') loadTasks()
  else if (name === 'whitelist') loadWhitelist()
  else loadFindings(false)
})

/* ---------- 扫描任务 ---------- */

const changeEngine = async () => {
  const serial = ++engineSerial
  scanForm.value.agentIds = []
  engineReady.value = new Set(); engineError.value = ''; engineLoading.value = false
  const engine = scanForm.value.engine
  if (engine === 'builtin') return
  engineLoading.value = true
  try {
    const ready = new Set()
    for (let page = 1, total = 1; (page - 1) * 100 < total; page++) {
      const data = await (engine === 'yara' ? fetchYaraStatus : fetchClamavStatus)(page, 100)
      if (serial !== engineSerial) return
      total = Number(data.total || 0)
      for (const row of data.items || []) if (row.state === 'ready') ready.add(row.agent_id)
      if (!data.items?.length || page >= 1000) break
    }
    if (serial === engineSerial) engineReady.value = ready
  } catch (e) { if (serial === engineSerial) engineError.value = e.message || engineLabel(engine) + ' 状态加载失败' }
  finally { if (serial === engineSerial) engineLoading.value = false }
}
const openScan = async (mode) => {
  try {
    agents.value = await fetchAgentsForSelect()
    scanForm.value = { agentIds: [], mode, name: '', pathsText: '', engine: 'builtin' }
    changeEngine()
    scanDlg.value = true
  } catch (e) { ElMessage.error(e.message || '主机状态加载失败') }
}

const submitScan = async () => {
  const form = scanForm.value
  if (scanSubmitting.value || engineLoading.value || (form.engine === 'builtin' && !db.usable)) return
  if (form.agentIds.some(id => !agents.value.some(a => a.id === id && eligible(a)))) return ElMessage.warning('目标主机当前不可用，请重新选择')
  if (!form.agentIds.length) return ElMessage({ message: '请选择目标主机', type: 'warning' })
  const paths = form.pathsText.split('\n').map(p => p.trim()).filter(Boolean)
  if (form.mode === 3 && !paths.length) return ElMessage({ message: '自定义扫描需填写路径', type: 'warning' })
  scanSubmitting.value = true
  try {
    await createVirusTask(form.agentIds, form.mode, form.mode === 3 ? paths : [], form.name || undefined, form.engine)
    scanDlg.value = false
    msg('扫描任务已下发，结果将实时上报')
    tasksPage.value = 1
    if (tab.value === 'tasks') loadTasks()
    else tab.value = 'tasks'
  } catch (e) {
    ElMessage({ message: e?.message || '任务创建失败', type: 'error' })
  } finally {
    scanSubmitting.value = false
  }
}

/* ---------- 检出处置 ---------- */

const act = async (ids, action) => {
  if (!ids || !ids.length) return
  const labels = {
    quarantine: '隔离', delete: '删除', restore: '恢复', whitelist: '加白',
  }
  const warnings = {
    delete: '删除会永久移除经摘要校验的文件或隔离对象，确定继续？',
    whitelist: '加白后该哈希全局生效（跨路径），后续扫描自动过滤，确定继续？',
  }
  try {
    if (warnings[action]) await ElMessageBox.confirm(warnings[action], `确认${labels[action]}`, { type: 'warning' })
    await virusAct(ids, action)
    msg(action === 'whitelist' ? '白名单策略已保存，已有证据保留' : `已提交${labels[action]}（${ids.length} 项），等待每个文件的回执`)
    loadFindings(false)
  } catch (e) {
    if (e !== 'cancel' && e?.message) ElMessage({ message: e.message, type: 'error' })
  }
}

/* ---------- 特征库 ---------- */

const pickFile = () => fileInput.value?.click()

const onFileChange = async (e) => {
  const file = e.target.files?.[0]
  e.target.value = ''
  if (!file) return
  importing.value = true
  try {
    const message = await confirmSignatureImport(file)
    if (!message) return
    msg(message)
    await loadFindings(false)
    watchDistribution()
  } catch (err) {
    ElMessage({ message: err?.message || '导入失败', type: 'error' })
  } finally {
    importing.value = false
  }
}

function watchDistribution() {
  clearInterval(syncTimer)
  if (!db.usable) return
  let updates = 0
  const timer = syncTimer = setInterval(async () => {
    if (++updates >= 12) clearInterval(timer)
    try {
      const stats = await fetchVirusStats()
      if (timer !== syncTimer || !stats.distribution) return
      if (stats.latestDb?.[0]?.db_version !== db.version) {
        clearInterval(timer)
        await loadFindings(false)
        return
      }
      db.distribution = stats.distribution
      if (db.distribution.synced === db.distribution.online) clearInterval(timer)
    } catch { clearInterval(timer); loadError.value = '同步状态刷新失败，请手动刷新概况' }
  }, 5000)
}

const pushDb = async () => {
  pushing.value = true
  try {
    await pushVirusDb()
    watchDistribution()
    msg('特征库推送指令已下发，Agent 将限速下载并原子替换')
  } catch (e) {
    ElMessage({ message: e?.message || '推送失败', type: 'error' })
  } finally {
    pushing.value = false
  }
}

/* ---------- 白名单 ---------- */

const submitWl = async () => {
  if (!wlForm.value.value.trim()) return ElMessage({ message: '请填写白名单内容', type: 'warning' })
  wlSubmitting.value = true
  try {
    await addVirusWhitelist(wlForm.value.type, wlForm.value.value.trim(), wlForm.value.remark.trim() || null)
    wlDlg.value = false
    wlForm.value = { type: 'hash', value: '', remark: '' }
    msg('白名单已保存')
    loadWhitelist()
  } catch (e) {
    ElMessage({ message: e?.message || '保存失败', type: 'error' })
  } finally {
    wlSubmitting.value = false
  }
}

const removeWl = async (row) => {
  try {
    await ElMessageBox.confirm(`删除后该${row.type === 'hash' ? '哈希' : '路径'}将恢复检测，确定删除？`, '删除白名单', { type: 'warning' })
    await removeVirusWhitelist(row.id)
    msg('白名单已删除')
    loadWhitelist()
  } catch (e) {
    if (e !== 'cancel' && e?.message) ElMessage({ message: e.message, type: 'error' })
  }
}

const saveRealtime = async () => {
  realtime.saving = true
  try { await updateVirusRealtime(realtime.enabled, realtime.action); msg('周期策略已保存，Agent 收到后生效') }
  catch (e) { ElMessage.error(e?.message || '保存周期策略失败') }
  finally { realtime.saving = false }
}
async function refreshDetail() {
  if (detail.loading || !detail.visible) return
  const serial = ++detail.serial
  detail.loading = true
  detail.error = ''
  try {
    const fetchRows = detail.kind === 'evidence' ? fetchVirusTaskEvidence : fetchVirusActionHistory
    const rows = await fetchRows(detail.id)
    if (!Array.isArray(rows)) throw new Error('回执数据格式异常')
    if (detail.kind === 'evidence' && (rows.some(row => !row?.agent_id) ||
        new Set(rows.map(row => row.agent_id)).size !== rows.length)) throw new Error('回执主机缺失或重复，请刷新重试')
    if (serial === detail.serial) detail.rows = rows
  } catch (e) {
    if (serial === detail.serial) {
      detail.rows = []
      detail.error = e?.message || '读取证据失败'
    }
  } finally {
    if (serial === detail.serial) detail.loading = false
  }
}
function showDetail(kind, row) {
  evidenceHost.value = ''
  attentionOnly.value = false
  limitedOnly.value = false
  Object.assign(detail, { visible: true, kind, id: row.id, task: kind === 'evidence' ? row : null, loading: false, rows: [] })
  refreshDetail()
}
const showEvidence = row => showDetail('evidence', row)
const showHistory = row => showDetail('history', row)
let poll, syncTimer
onMounted(() => {
  loadFindings()
  poll = setInterval(() => {
    if (document.visibilityState !== 'visible') return
    if (detail.visible && detail.rows.some(r => r.state === 'pending')) refreshDetail()
    if (tab.value === 'tasks' && !tasksLoading.value && tasks.value.some(t => t.status === 1)) loadTasks()
    if (tab.value === 'findings' && !findingsLoading.value && findings.value.some(f => f.pending)) loadFindings(false)
  }, 5000)
})
onUnmounted(() => { clearInterval(poll); clearInterval(syncTimer); ++detail.serial; ++engineSerial })
</script>

<style scoped>
.host-filter,.receipt-toolbar { display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap; padding:10px 14px; background:#eff7f6; color:#265b58; font-size:13px; border-radius:8px; margin-bottom:12px; overflow-wrap:anywhere; }
.evidence-item .el-button { margin-left:8px; }
.evidence-item p { margin:6px 0; }
.coverage-note { font-size: 12px; color: #64748b; line-height: 1.8; }
.digest { font-size: 11px; color: #64748b; overflow-wrap: anywhere; white-space: normal; }
.action-failure { color: #b91c1c; font-size: 12px; }
.evidence-item { padding: 12px 0; border-bottom: 1px solid #e2e8f0; overflow-wrap: anywhere; }
.toolbar { flex-wrap: wrap; }
.task-panel { margin-bottom:16px; }
.toolbar h4 { margin:0; }
.version { overflow-wrap:anywhere; color:#164f4c; font-weight:600; }
.version small { color:#667c84; font-weight:400; }
.counts,.notice { font-size:13px; line-height:1.7; margin:8px 0; }
.notice { color:#a04d0d; }
.grid-2eq > * { min-width:0; }
:deep(.el-tag) { white-space: normal; height: auto; min-height: 20px; }
</style>
