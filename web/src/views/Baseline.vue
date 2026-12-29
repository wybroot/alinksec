<template>
  <div class="baseline-page">
    <header class="page-intro">
      <div><h1>基线核查</h1><p>模板覆盖说明系统版本匹配，实际检查结论以主机回报为准。</p></div>
      <div class="page-actions">
        <el-button :loading="loading" @click="refresh">刷新</el-button>
        <el-button @click="$router.push('/baseline-templates')">基线模板</el-button>
        <el-button v-if="canWriteFix()" type="primary" @click="openCreate">+ 发起核查</el-button>
      </div>
    </header>
    <el-alert v-if="matrixError" type="error" :closable="false" :title="matrixError" />
    <section class="panel data-strip">
      <div><span>已发布模板</span><b>{{ matrix?.published_templates ?? '—' }}</b></div>
      <div><span>纳管主机</span><b>{{ matrix?.total_hosts ?? '—' }}</b></div>
      <div><span>有适用模板</span><b style="color:#08796e">{{ matrix?.covered_hosts ?? '—' }}</b></div>
      <div><span>未覆盖主机</span><b :style="matrix?.uncovered_hosts ? 'color:#b45309' : ''">{{ matrix?.uncovered_hosts ?? '—' }}</b></div>
    </section>
    <section v-if="matrix && (!matrix.published_templates || matrix.uncovered_hosts)" class="panel uncovered">
      <h4>{{ matrix.published_templates ? '部分系统尚未覆盖' : '尚无可用的已发布模板' }}</h4>
      <div class="page-actions">
        <el-tag v-for="row in uncoveredSystems.slice(0, 8)" :key="row.os_type + ':' + row.os_version" type="warning" effect="plain">{{ row.os_version || '未知版本' }} · {{ row.uncovered_hosts }} 台</el-tag>
        <span v-if="uncoveredSystems.length > 8">另有 {{ uncoveredSystems.length - 8 }} 种系统版本</span>
      </div>
      <p>管理员可在「基线模板」的随版目录选择对应系统，导入候选版本，审核并在测试主机上核查通过后发布。</p>
    </section>
    <div class="panel">
      <div class="toolbar">
        <strong>{{ selectedId ? '所选任务' : '最新任务' }}{{ task ? ' · ' + (task.name || task.task_no) : '' }}</strong>
        <el-tag v-if="task" effect="plain">{{ statusText(task.status) }} · {{ task.progress ?? 0 }}%</el-tag>
        <div class="spacer"></div>
        <el-button v-if="selectedId" @click="selectTask(null)">返回最新任务</el-button>
        <el-button @click="showHistory">核查记录</el-button>
      </div>
      <el-alert v-if="loadError" :title="loadError" type="error" :closable="false" />
      <div v-else-if="rows.length">
        <p>{{ lastSummary }}</p>
        <div class="results">
          <div>平均自动检查得分 <b>{{ avgScore ?? '—' }}</b></div>
          <div v-for="c in catStats" :key="c.category">
            {{ c.category }} <b>{{ c.total && !Number(c.legacy) ? Math.round(c.passed * 100 / c.total) + '%' : '—' }}</b>
            <small>通过 {{ c.passed }}/{{ c.total }} · 异常 {{ c.errors ?? 0 }}</small>
          </div>
        </div>
      </div>
      <el-empty v-else :image-size="68" :description="loading ? '正在读取核查结果' : task ? '此任务尚无主机回报，可从核查记录查看其他任务' : '暂无核查记录，发布适用模板后即可发起核查'" />
      <el-table v-if="rows.length" :data="rows" stripe>
        <el-table-column prop="host" label="主机" width="170" />
        <el-table-column prop="tpl" label="核查任务" width="220" />
        <el-table-column label="自动检查通过率" width="200">
          <template #default="{ row }"><span v-if="row.legacy" style="color:#b45309">旧结果待重新核查</span><el-progress v-else :percentage="row.rate" :stroke-width="8" :color="row.rate > 80 ? '#16a34a' : row.rate > 60 ? '#f59e0b' : '#dc2626'" /></template>
        </el-table-column>
        <el-table-column label="不合规（严重/高/中/低）" width="180">
          <template #default="{ row }"><span class="mono" style="color:#dc2626">{{ row.c }}</span> / {{ row.h }} / {{ row.m }} / {{ row.l }}</template>
        </el-table-column>
        <el-table-column label="异常 / 旧结果" width="120"><template #default="{ row }">{{ row.errors }} / {{ row.legacy }}</template></el-table-column>
        <el-table-column prop="time" label="核查时间" width="150" />
        <el-table-column label="操作" fixed="right" width="132">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="viewDetail(row)">明细</el-button>
            <el-button v-if="canWriteFix()" link type="warning" size="small" @click="viewDetail(row, true)">修复不合规项</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <div class="toolbar" style="margin-top:16px">
      <el-button plain @click="$router.push('/scap')">XCCDF / OVAL 核查</el-button>
      <el-button plain @click="openPatchRepo">离线补丁仓库</el-button>
      <el-button plain @click="openFixTasks">修复任务记录</el-button>
    </div>

    <el-dialog v-model="history.visible" title="核查记录" width="min(880px, calc(100vw - 24px))">
      <el-alert v-if="history.error" type="error" :title="history.error" :closable="false" />
      <el-table v-loading="history.loading" :data="history.list" empty-text="暂无任务">
        <el-table-column label="核查任务" min-width="210"><template #default="{row}">{{ row.name }}<p>{{ row.task_no }}</p></template></el-table-column>
        <el-table-column label="状态" width="135"><template #default="{row}">{{ statusText(row.status) }} · {{ row.progress ?? 0 }}%</template></el-table-column>
        <el-table-column prop="agent_count" label="已回报主机" width="112" />
        <el-table-column label="发起时间" width="130"><template #default="{row}">{{ fmtTime(row.created_at) }}</template></el-table-column>
        <el-table-column label="操作" width="96" fixed="right"><template #default="{row}"><el-button type="primary" link @click="selectTask(row.id)">查看结果</el-button></template></el-table-column>
      </el-table>
      <el-pagination v-if="history.total > 10" layout="prev,pager,next" :page-size="10" :total="history.total" :current-page="history.page" :disabled="history.loading" @current-change="loadHistory" />
    </el-dialog>

    <!-- 发起核查 -->
    <el-dialog v-model="dlg.visible" title="发起基线核查" width="min(640px, calc(100vw - 32px))">
      <el-form label-width="90px">
        <el-form-item label="任务名称">
          <el-input v-model="dlg.name" placeholder="留空自动生成" maxlength="64" />
        </el-form-item>
        <el-form-item label="基线模板">
          <el-switch v-model="dlg.automatic" active-text="按 Agent 系统自动选择" style="margin-bottom:8px" />
          <el-select v-if="!dlg.automatic" v-model="dlg.templateIds" multiple placeholder="选择基线模板（可多选）" style="width:100%">
            <el-option v-for="t in templates" :key="t.id" :label="`${t.name}（${t.item_count} 项）`" :value="t.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="目标主机">
          <el-select v-model="dlg.agentIds" multiple filterable placeholder="选择主机（按 OS 自动过滤适用项）" style="width:100%">
            <el-option v-for="h in hosts" :key="h.agentId" :label="`${h.host} · ${h.ip} · ${h.os}`" :value="h.agentId" />
          </el-select>
          <div style="font-size:12px;color:#94a3b8;margin-top:4px">离线主机将在上线后收到指令（指令 30 分钟超时兜底）</div>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dlg.visible = false">取消</el-button>
        <el-button type="primary" :loading="dlg.loading" @click="submit">下发核查</el-button>
      </template>
    </el-dialog>

    <!-- 单机明细 -->
    <el-dialog v-model="detail.visible" :title="`${detail.host} · 核查明细`" width="min(920px, calc(100vw - 32px))">
      <div class="toolbar">
        <el-button @click="complianceVisible = true">等保条款与证据</el-button>
        <span style="font-size:12px;color:#94a3b8">未通过且支持自动修复的项可勾选提交：Agent 将 备份 → 执行 → 复核 → 失败自动回滚</span>
        <div class="spacer"></div>
        <el-button type="warning" :disabled="!fixSel.length" :loading="fixLoading" @click="submitFix">一键修复所选（{{ fixSel.length }}）</el-button>
      </div>
      <el-table :data="detail.items" stripe max-height="440" @selection-change="(s) => (fixSel = s)">
        <el-table-column type="selection" width="42" :selectable="(r) => !r.passed && r.fixable" />
        <el-table-column prop="code" label="编号" width="130" />
        <el-table-column prop="template_version" label="模板版本" width="100" />
        <el-table-column prop="name" label="检查项" min-width="200" />
        <el-table-column prop="category" label="类别" width="100" />
        <el-table-column label="严重度" width="80">
          <template #default="{ row }">
            <span :class="['sev', `sev-${sevClass(row.severity)}`]">{{ sevText(row.severity) }}</span>
          </template>
        </el-table-column>
        <el-table-column label="结果" width="100">
          <template #default="{ row }">
            <span :style="{ color: row.passed ? '#16a34a' : '#dc2626', fontWeight: 600 }">{{ row.execution_status === 'error' ? '执行异常' : row.execution_status === 'legacy' ? (row.passed ? '通过（旧）' : '未通过（旧）') : row.passed ? '通过' : '不合规' }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="actual" label="实测值 / 失败原因" min-width="200" show-overflow-tooltip>
          <template #default="{ row }">{{ row.message || row.actual || '—' }}</template>
        </el-table-column>
        <el-table-column label="可修复" width="70">
          <template #default="{ row }">
            <span v-if="row.passed" style="color:#94a3b8">—</span>
            <span v-else-if="row.fixable" style="color:#16a34a">支持</span>
            <span v-else style="color:#94a3b8" title="无修复脚本或需人工处理">人工</span>
          </template>
        </el-table-column>
      </el-table>
      <template #footer><el-button @click="detail.visible = false">关闭</el-button></template>
    </el-dialog>

    <el-dialog v-model="complianceVisible" title="等保条款与证据" width="min(1100px, calc(100vw - 24px))" destroy-on-close>
      <BaselineCompliance v-if="complianceVisible && detail.taskId" :key="`${detail.taskId}:${detail.agentId}`" :task-id="detail.taskId" :agent-id="detail.agentId" />
    </el-dialog>

    <!-- 修复任务记录 -->
    <el-dialog v-model="fixTasks.visible" title="修复任务记录" width="min(1100px, calc(100% - 24px))">
      <el-alert v-if="fixTasks.error" :title="fixTasks.error" type="error" :closable="false" style="margin-bottom:8px" />
      <el-table :data="fixTasks.list" stripe max-height="440">
        <el-table-column prop="task_no" label="任务号" width="160" />
        <el-table-column label="类型" width="86">
          <template #default="{ row }">
            <el-tag size="small" :type="Number(row.type) === 2 ? 'warning' : 'success'" effect="plain">{{ Number(row.type) === 2 ? '软件包' : '配置类' }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="name" label="名称" min-width="140" show-overflow-tooltip />
        <el-table-column label="进度（成功/失败/总数）" width="140">
          <template #default="{ row }">{{ row.ok_records }} / {{ row.failed_records }} / {{ row.total_records }}</template>
        </el-table-column>
        <el-table-column label="审批" width="150">
          <template #default="{ row }">
            <span v-if="Number(row.type) !== 2" style="color:#94a3b8">—</span>
            <span v-else-if="row.approved" style="color:#16a34a">{{ row.approver || '已审批' }}</span>
            <el-button v-else-if="Number(row.status) === 0 && canApprove(row)" link type="warning" size="small" @click="approveTask(row)">审批放行</el-button>
            <span v-else>{{ row.approver_id ? row.approver : '旧任务，请重建' }}</span>
          </template>
        </el-table-column>
        <el-table-column label="维护窗口 / 停止原因" min-width="190"><template #default="{ row }">{{ row.window_start ? `${fmtTime(row.window_start)} 至 ${fmtTime(row.window_end)}` : '审批后立即进入派发' }}<br /><span style="color:#b45309">{{ row.failure_reason }}</span></template></el-table-column>
        <el-table-column label="状态" width="90">
          <template #default="{ row }">
            <span :style="{ color: fixStatusColor(row) }">{{ fixStatusText(row) }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="created_at" label="创建时间" width="150">
          <template #default="{ row }">{{ fmtTime(row.created_at) }}</template>
        </el-table-column>
        <el-table-column label="操作" fixed="right" width="130">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="viewFixRecords(row)">明细</el-button>
            <el-button v-if="Number(row.type) === 2 && Number(row.status) <= 1 && canCancel(row)" link type="warning" size="small" @click="cancelTask(row)">取消</el-button>
          </template>
        </el-table-column>
      </el-table>
      <el-pagination v-if="fixTasks.total > 0" v-model:current-page="fixTasks.page" :page-size="fixTasks.size" :total="fixTasks.total" layout="total, prev, pager, next" style="margin-top:12px" @current-change="loadFixTasks" />
    </el-dialog>

    <!-- 修复明细 -->
    <el-dialog v-model="fixRecDlg.visible" :title="`修复明细 · ${fixRecDlg.name}`" width="min(1100px, calc(100% - 24px))">
      <p v-if="Number(fixRecDlg.task?.type) === 2">审批账号：{{ fixRecDlg.task.approver }} · 指定账号 ID {{ fixRecDlg.task.approver_id || '旧任务未知' }} · 实际审批 ID {{ fixRecDlg.task.approved_by || '尚未审批' }}</p>
      <p v-if="fixRecDlg.task?.failure_reason" style="color:#b45309">{{ fixRecDlg.task.failure_reason }}</p>
      <el-table :data="fixRecDlg.list" stripe max-height="480">
        <el-table-column prop="hostname" label="主机" width="130" />
        <el-table-column prop="code" label="基线项" width="130" />
        <el-table-column prop="name" label="检查项" min-width="180" show-overflow-tooltip />
        <el-table-column label="结果" width="110">
          <template #default="{ row }">
            <span :style="{ color: FIX_REC_COLOR[Number(row.status)] || '#64748b', fontWeight: 600 }">{{ FIX_REC_STATUS[Number(row.status)] || '未知' }}</span>
          </template>
        </el-table-column>
        <el-table-column label="派发 / 执行阶段" min-width="155">
          <template #default="{ row }">
            <span :style="{ color: fixRecordStageDisplay(row, fixRecDlg.task).color }">{{ fixRecordStageDisplay(row, fixRecDlg.task).label }}</span>
            <div v-if="row.command_id" class="mono" style="font-size:11px;color:#64748b">{{ row.command_id }}</div>
          </template>
        </el-table-column>
        <el-table-column prop="log" label="执行日志（备份/执行/复核/回滚）" min-width="320">
          <template #default="{ row }"><pre class="mono" style="white-space:pre-wrap;margin:0;font-size:11px">{{ row.log || '—' }}</pre></template>
        </el-table-column>
      </el-table>
    </el-dialog>
    <!-- 补丁仓库 -->
    <el-dialog v-model="patchDlg.visible" title="离线补丁仓库" width="min(1100px, calc(100vw - 24px))">
      <div class="toolbar">
        <el-select v-model="patchDlg.osType" clearable placeholder="系统" style="width:120px" @change="resetAndLoadPatches">
          <el-option label="Linux" :value="1" /><el-option label="Windows" :value="2" />
        </el-select>
        <el-input v-model="patchDlg.keyword" placeholder="包名/版本" clearable style="width:180px" @keyup.enter="resetAndLoadPatches" @clear="resetAndLoadPatches" />
        <div class="spacer"></div>
        <el-button type="primary" plain @click="patchImport.visible = true">导入补丁包</el-button>
      </div>
      <el-alert v-if="patchDlg.error" :title="patchDlg.error" type="error" :closable="false" style="margin-bottom:8px" />
      <el-table :data="patchDlg.list" stripe max-height="380">
        <el-table-column label="系统" width="110">
          <template #default="{ row }">{{ row.os_type === 1 ? 'Linux' : 'Windows' }}{{ row.os_version ? ' / ' + row.os_version : '' }}</template>
        </el-table-column>
        <el-table-column label="包范围" min-width="180">
          <template #default="{ row }">{{ row.distro_id || '未声明' }} / {{ row.distro_version || '未声明' }} / {{ row.architecture || '未声明' }}</template>
        </el-table-column>
        <el-table-column prop="pkg_name" label="包名" min-width="140" />
        <el-table-column prop="target_version" label="目标版本" min-width="140" />
        <el-table-column label="类型" width="70">
          <template #default="{ row }"><el-tag size="small" effect="plain">{{ row.repo_type }}</el-tag></template>
        </el-table-column>
        <el-table-column label="验证与复核" min-width="170">
          <template #default="{ row }">
            <div>{{ row.metadata_status === 'validated' ? '包头已核验' : '历史包，需重新导入' }}</div>
            <div>{{ (row.reviews || []).filter(r => !r.revoked_at).length }} 条未撤销人工复核</div>
            <el-button v-if="row.metadata_status === 'validated'" link type="primary" @click="openPatchReview(row)">查看并复核</el-button>
          </template>
        </el-table-column>
        <el-table-column label="大小" width="90">
          <template #default="{ row }">{{ (row.size / 1048576).toFixed(1) }} MB</template>
        </el-table-column>
        <el-table-column prop="sha256" label="SHA256" width="120" show-overflow-tooltip>
          <template #default="{ row }"><span class="mono" style="font-size:11px">{{ String(row.sha256 || '').slice(0, 16) }}…</span></template>
        </el-table-column>
      </el-table>
      <el-pagination v-if="patchDlg.total > 0" v-model:current-page="patchDlg.page" :page-size="patchDlg.size" :total="patchDlg.total" layout="total, prev, pager, next" style="margin-top:12px" @current-change="loadPatches" />
    </el-dialog>

    <!-- 导入补丁 -->
    <el-dialog v-model="patchImport.visible" title="导入补丁包" width="min(520px, calc(100vw - 24px))">
      <el-form label-width="96px">
        <el-form-item label="补丁文件">
          <input type="file" @change="e => (patchImport.file = e.target.files[0])" />
        </el-form-item>
        <el-form-item label="系统" required>
          <el-select v-model="patchImport.osType" style="width:160px">
            <el-option label="Linux" :value="1" />
          </el-select>
        </el-form-item>
        <el-form-item label="系统版本">
          <el-input v-model="patchImport.osVersion" placeholder="仅作显示，例如 Ubuntu 24.04" style="width:240px" />
        </el-form-item>
        <el-form-item label="发行版标识" required><el-input v-model="patchImport.distroId" placeholder="ubuntu / debian / rhel（精确标识）" /></el-form-item>
        <el-form-item label="发行版版本" required><el-input v-model="patchImport.distroVersion" placeholder="24.04 / 12 / 9（精确版本）" /></el-form-item>
        <el-form-item label="包架构" required><el-input v-model="patchImport.architecture" placeholder="amd64 / arm64 / all / x86_64 / noarch" /></el-form-item>
        <el-form-item label="包名" required>
          <el-input v-model="patchImport.pkgName" placeholder="实际二进制包名，例如 openssl" style="width:240px" />
        </el-form-item>
        <el-form-item label="目标版本" required>
          <el-input v-model="patchImport.targetVersion" placeholder="1.1.1k-26.el7_9" style="width:240px" />
        </el-form-item>
        <el-form-item label="包类型">
          <el-select v-model="patchImport.repoType" clearable placeholder="按扩展名自动识别" style="width:160px">
            <el-option label="rpm" value="rpm" /><el-option label="deb" value="deb" />
          </el-select>
        </el-form-item>
        <el-alert type="info" :closable="false" show-icon
          title="平台核验实际包名、完整版本和架构；发行版适用性及 CVE 修复目标需另行人工复核。Windows 补丁请人工处理。" />
      </el-form>
      <template #footer>
        <el-button @click="patchImport.visible = false">取消</el-button>
        <el-button type="primary" :loading="patchImport.loading" @click="submitPatchImport">导入</el-button>
      </template>
    </el-dialog>
    <el-dialog v-model="patchReview.visible" title="补丁适用性与修复目标复核" width="min(780px, calc(100vw - 24px))">
      <el-alert type="warning" :closable="false" title="包头核验仅确认包内信息。发行版适用性及该版本修复 CVE 的结论由复核人负责；平台未认证厂商声明。规则或补丁变化后需重新复核。" />
      <p v-if="patchReview.patch">{{ patchReview.patch.pkg_name }} · {{ patchReview.patch.target_version }} · {{ patchReview.patch.distro_id }} {{ patchReview.patch.distro_version }} · {{ patchReview.patch.architecture }}</p>
      <el-form label-width="96px">
        <el-form-item label="CVE 编号"><el-input v-model="patchReview.cveId" placeholder="CVE-2026-12345" /><el-button @click="loadPatchReviewContext">查看当前依据</el-button></el-form-item>
      </el-form>
      <template v-if="patchReview.context">
        <p>正在复核：{{ patchReview.context.cve.cve_id }}</p>
        <p class="mono" style="overflow-wrap:anywhere">补丁 SHA256：{{ patchReview.context.patch.sha256 }}</p>
        <p>规则来源：{{ patchReview.context.cve.rule_source_id }}</p>
        <p class="mono" style="overflow-wrap:anywhere">规则指纹：{{ patchReview.context.cve.rule_digest }}</p>
        <pre style="white-space:pre-wrap;max-height:220px;overflow:auto;font-size:12px">{{ formatReviewEvidence(patchReview.context.cve) }}</pre>
        <el-input v-model="patchReview.notes" type="textarea" :rows="3" maxlength="2048" placeholder="填写发行版适用性、二进制包修复目标及来源依据，至少 10 字" />
        <el-checkbox v-model="patchReview.acknowledged" style="white-space:normal;height:auto">我已核对上述具体补丁、系统范围和当前 CVE 修复目标</el-checkbox>
      </template>
      <el-table :data="patchReview.patch?.reviews || []" max-height="180">
        <el-table-column prop="cve_id" label="历史复核" /><el-table-column prop="reviewed_by" label="复核人 ID" width="100" />
        <el-table-column prop="notes" label="依据" show-overflow-tooltip />
        <el-table-column label="状态" width="100"><template #default="{ row }"><span v-if="row.revoked_at">已撤销</span><el-button v-else link type="danger" @click="revokeReview(row)">撤销</el-button></template></el-table-column>
      </el-table>
      <template #footer><el-button @click="patchReview.visible = false">关闭</el-button><el-button type="primary" :disabled="!patchReview.context || !patchReview.acknowledged" :loading="patchReview.loading" @click="submitPatchReview">确认人工复核</el-button></template>
    </el-dialog>
  </div>
</template>

<script setup>
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { parseTimestamp } from '../utils/hostTelemetry'
import {
  fetchPatchReviewContext, reviewPatch, revokePatchReview, createBaselineTask, createFixTask, fetchBaselineSummary, fetchBaselineTasks, fetchBaselineOsMatrix, fetchBaselineCategoryStats, approveFixTask, fetchPatches, importPatch,
  fetchBaselineTaskDetail, fetchBaselineTemplates, fetchBaselineCoverage, fetchFixTaskRecords, fetchFixTasks, fetchAllHosts, cancelFixTask, getUser,
} from '../api'

import BaselineCompliance from '../components/BaselineCompliance.vue'
import { fixTaskStatusDisplay, fixRecordStageDisplay } from '../utils/fixStatus'
const complianceVisible = ref(false)

const fmtTime = (iso) => {
  if (!iso) return '—'
  const d = parseTimestamp(iso)
  if (!d) return '—'
  const p = (x) => String(x).padStart(2, '0')
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`
}

const msg = (t, type = 'success') => ElMessage({ message: t, type, duration: 2200 })
const rows = ref([])
const templates = ref([])
const hosts = ref([])
const catStats = ref([])

/* ---------------- 发起核查 ---------------- */

const dlg = reactive({ visible: false, loading: false, name: '', automatic: true, templateIds: [], agentIds: [] })

async function openCreate() {
  dlg.visible = true
  templates.value = []
  hosts.value = []
  dlg.name = ''
  dlg.automatic = true
  dlg.templateIds = []
  dlg.agentIds = []
  try {
    const [tpls, list] = await Promise.all([fetchBaselineTemplates(), fetchAllHosts()])
    templates.value = (tpls || []).filter((t) => t.enabled === true || t.enabled === 1)
    hosts.value = list
  } catch (e) {
    msg(e.message || '基础数据加载失败', 'error')
  }
}

async function submit() {
  if (!dlg.automatic && !dlg.templateIds.length) return msg('请选择基线模板', 'warning')
  if (!dlg.agentIds.length) return msg('请选择目标主机', 'warning')
  dlg.loading = true
  try {
    const selected = dlg.automatic ? [] : dlg.templateIds
    const coverage = await fetchBaselineCoverage(dlg.agentIds, selected)
    const uncovered = coverage.filter((row) => !row.covered)
    if (uncovered.length) throw new Error(`以下主机没有适用模板：${uncovered.map((row) => row.agent_id).join('、')}。请先在基线模板页发布相应系统的模板。`)
    const result = await createBaselineTask(dlg.agentIds, selected, dlg.name || null)
    dlg.visible = false
    msg(`核查任务已下发：${dlg.agentIds.length} 台主机`)
    await selectTask(result.taskId)
  } catch (e) {
    msg(e.message || '任务创建失败', 'error')
  } finally {
    dlg.loading = false
  }
}

/* ---------------- 明细 + 一键修复 ---------------- */

const detail = reactive({ visible: false, host: '', items: [], agentId: '', taskId: null })
const fixSel = ref([])
const fixLoading = ref(false)

async function viewDetail(row, onlyFailed = false) {
  detail.host = row.host
  detail.agentId = row.agentId
  detail.taskId = row.taskId
  detail.items = []
  fixSel.value = []
  detail.visible = true
  try {
    // onlyFailed = 修复入口：只拉失败项（passed=false）
    const items = await fetchBaselineTaskDetail(row.taskId, row.agentId, onlyFailed ? false : undefined)
    detail.items = items || []
  } catch (e) {
    msg(e.message || '明细加载失败', 'error')
  }
}

/** 提交修复：Agent 端 备份 → 执行 → 复核 → 失败回滚 */
async function submitFix() {
  if (!fixSel.value.length) return
  if (fixSel.value.length > 50) return msg('单次最多修复 50 项，请分批提交', 'warning')
  fixLoading.value = true
  try {
    const items = fixSel.value.map((r) => ({ agentId: detail.agentId, itemId: r.item_id }))
    const res = await createFixTask(items)
    detail.visible = false
    msg(`修复任务已创建并进入派发队列（任务号 ${res?.taskId ?? ''}），请在「修复任务记录」查看派发阶段与逐项结果`)
  } catch (e) {
    msg(e.message || '修复任务创建失败', 'error')
  } finally {
    fixLoading.value = false
  }
}

/* ---------------- 修复任务记录 ---------------- */

const fixStatusText = (row) => fixTaskStatusDisplay(row).label
const fixStatusColor = (row) => fixTaskStatusDisplay(row).color
const FIX_REC_STATUS = { 0: '待执行', 1: '修复成功', 2: '失败已回滚', 3: '失败未回滚', 5: '未完成', 6: '等待重启复核', 7: '安装状态待复核', 8: '人工结束复核' }
const FIX_REC_COLOR = { 0: '#94a3b8', 1: '#16a34a', 2: '#f59e0b', 3: '#dc2626', 5: '#f59e0b' }

async function approveTask(row) {
  try {
    const res = await approveFixTask(row.id)
    const state = res?.state === 'waiting_window' ? '已审批，等待维护窗口自动派发' : '已审批并加入派发队列'
    msg(`任务 ${row.task_no} ${state}`)
    loadFixTasks()
  } catch (e) {
    msg(e.message || '审批失败', 'error')
  }
}
const actorId = () => Number(getUser()?.id || 0)
const canWriteFix = () => ['admin', 'operator'].includes(getUser()?.role)
const canApprove = row => canWriteFix() && actorId() > 0 && actorId() === Number(row.approver_id)
const canCancel = row => canWriteFix() && actorId() > 0 && [Number(row.approver_id), Number(row.created_by)].includes(actorId())
async function cancelTask(row) {
  try {
    const { value } = await ElMessageBox.prompt('填写原因。仅能取消尚未送出的任务；已开始的安装需要查看结果并人工处理。', '取消软件包修复', { inputValidator: value => value?.trim()?.length >= 2 || '请填写至少 2 字原因' })
    await cancelFixTask(row.id, value); msg('任务已取消，待推指令和下载凭证已停止'); await loadFixTasks()
  } catch (error) { if (error !== 'cancel' && error !== 'close') msg(error.message || '取消失败', 'error') }
}

/* ---------------- 补丁仓库 ---------------- */

const patchDlg = reactive({ visible: false, list: [], osType: null, keyword: '', page: 1, size: 20, total: 0, error: '' })
const patchImport = reactive({ visible: false, loading: false, file: null, osType: 1, osVersion: '', pkgName: '', targetVersion: '', repoType: '', distroId: '', distroVersion: '', architecture: '' })

async function openPatchRepo() {
  patchDlg.visible = true
  patchDlg.page = 1
  loadPatches()
}

function resetAndLoadPatches() {
  patchDlg.page = 1
  loadPatches()
}

async function loadPatches() {
  try {
    const res = await fetchPatches({ page: patchDlg.page, size: patchDlg.size, osType: patchDlg.osType, keyword: patchDlg.keyword })
    const list = res?.list || []
    patchDlg.list = list
    patchDlg.total = Number(res?.total ?? list.length)
    patchDlg.error = ''
  } catch (e) {
    patchDlg.error = e.message || '补丁清单加载失败'
    msg(patchDlg.error, 'error')
  }
}

async function submitPatchImport() {
  if (!patchImport.file || !patchImport.pkgName.trim() || !patchImport.targetVersion.trim() || !patchImport.distroId.trim() || !patchImport.distroVersion.trim() || !patchImport.architecture.trim()) {
    return msg('请补全文件、包名、完整版本、发行版与包架构', 'warning')
  }
  patchImport.loading = true
  try {
    const fd = new FormData()
    fd.append('file', patchImport.file)
    fd.append('osType', patchImport.osType)
    fd.append('osVersion', patchImport.osVersion)
    fd.append('pkgName', patchImport.pkgName.trim())
    fd.append('targetVersion', patchImport.targetVersion.trim())
    for (const field of ['distroId', 'distroVersion', 'architecture']) fd.append(field, patchImport[field].trim())
    if (patchImport.repoType) fd.append('repoType', patchImport.repoType)
    await importPatch(fd)
    patchImport.visible = false
    msg('补丁包导入成功')
    loadPatches()
  } catch (e) {
    msg(e.message || '导入失败', 'error')
  } finally {
    patchImport.loading = false
  }
}

const patchReview = reactive({ visible: false, loading: false, patch: null, cveId: '', context: null, notes: '', acknowledged: false })
watch(() => patchReview.cveId, () => { patchReview.context = null; patchReview.acknowledged = false })
function openPatchReview(row) { Object.assign(patchReview, { visible: true, patch: row, cveId: '', context: null, notes: '', acknowledged: false }) }
function formatReviewEvidence(cve) {
  try { return JSON.stringify({ provenance: JSON.parse(cve.provenance), affected: JSON.parse(cve.affected) }, null, 2) }
  catch { return '依据无法读取，请重新核对' }
}
async function loadPatchReviewContext() {
  patchReview.context = null; patchReview.acknowledged = false
  const id = patchReview.patch.id, cveId = patchReview.cveId.trim()
  try {
    const context = await fetchPatchReviewContext(id, cveId)
    if (patchReview.patch?.id === id && patchReview.cveId.trim() === cveId) patchReview.context = context
  }
  catch (e) { msg(e.message || '当前复核依据不可用', 'error') }
}
async function submitPatchReview() {
  if (patchReview.notes.trim().length < 10) return msg('请填写至少 10 字的复核依据', 'warning')
  patchReview.loading = true
  try {
    const ctx = patchReview.context
    await reviewPatch(patchReview.patch.id, { cveId: ctx.cve.cve_id, ruleDigest: ctx.cve.rule_digest, patchDigest: ctx.patchDigest, notes: patchReview.notes, acknowledged: patchReview.acknowledged })
    patchReview.visible = false; msg('人工复核已记录；创建与派发时会再次核对'); await loadPatches()
  } catch (e) { patchReview.context = null; patchReview.acknowledged = false; msg(e.message || '复核失败，请重新查看依据', 'error') }
  finally { patchReview.loading = false }
}
async function revokeReview(row) {
  try {
    const { value } = await ElMessageBox.prompt('填写撤销原因。引用这条复核的待派发任务将被阻断。', '撤销人工复核', { inputValidator: v => !!v?.trim() || '请填写撤销原因' })
    await revokePatchReview(patchReview.patch.id, row.id, value); await loadPatches()
    patchReview.patch = patchDlg.list.find(p => p.id === patchReview.patch.id); patchReview.context = null; patchReview.acknowledged = false
    msg('复核已撤销')
  } catch (e) { if (e !== 'cancel' && e !== 'close') msg(e.message || '撤销失败', 'error') }
}

const fixTasks = reactive({ visible: false, list: [], page: 1, size: 20, total: 0, error: '' })
const fixRecDlg = reactive({ visible: false, name: '', list: [], task: null })

async function loadFixTasks() {
  try {
    const res = await fetchFixTasks({ page: fixTasks.page, size: fixTasks.size })
    const list = res?.list || []
    fixTasks.list = list
    fixTasks.total = Number(res?.total ?? list.length)
    fixTasks.error = ''
  } catch (e) {
    fixTasks.error = e.message || '修复任务加载失败'
    msg(fixTasks.error, 'error')
  }
}

async function openFixTasks() {
  fixTasks.visible = true
  fixTasks.page = 1
  fixTasks.list = []
  fixTasks.error = ''
  await loadFixTasks()
}

async function viewFixRecords(row) {
  fixRecDlg.name = `${row.task_no} ${row.name || ''}`
  fixRecDlg.list = []
  fixRecDlg.task = null
  fixRecDlg.visible = true
  try {
    const res = await fetchFixTaskRecords(row.id)
    fixRecDlg.list = res?.list || []
    fixRecDlg.task = res?.task || null
  } catch (e) {
    msg(e.message || '修复明细加载失败', 'error')
  }
}

const SEV_TEXT = { 4: '严重', 3: '高', 2: '中', 1: '低' }
const SEV_CLASS = { 4: 'critical', 3: 'high', 2: 'medium', 1: 'low' }
const sevText = (n) => SEV_TEXT[Number(n)] || '低'
const sevClass = (n) => SEV_CLASS[Number(n)] || 'low'

/* ---------------- 图表（真实数据） ---------------- */

const avgScore = computed(() => rows.value.length && !rows.value.some((r) => r.legacy)
  ? Math.round(rows.value.reduce((s, r) => s + r.rate, 0) / rows.value.length)
  : null)

const lastSummary = computed(() => {
  if (!rows.value.length) return '暂无核查数据：点击「发起核查」创建首个任务'
  const failed = rows.value.reduce((s, r) => s + r.c + r.h + r.m + r.l, 0)
  const time = rows.value.map(r => r.time).sort().pop()
  const errors = rows.value.reduce((s, r) => s + r.errors, 0)
  const legacy = rows.value.reduce((s, r) => s + r.legacy, 0)
  return `最后回报 ${time} · 已回报 ${rows.value.length} 台 · 不合规项 ${failed} · 执行异常 ${errors} · 旧结果 ${legacy}`
})

/* ---------------- 加载 ---------------- */

const task = ref(null), selectedId = ref(null), matrix = ref(null)
const loading = ref(false), loadError = ref(''), matrixError = ref('')
const uncoveredSystems = computed(() => (matrix.value?.distro_matrix || []).filter(row => row.uncovered_hosts > 0))
const statusText = value => ['待开始', '核查中', '已完成', '已超时', '已取消'][value] || '未知'
const history = reactive({ visible: false, loading: false, page: 1, total: 0, list: [], error: '' })
let serial = 0, timer, historySerial = 0
function showHistory() {
  history.visible = true
  loadHistory(1)
}
async function loadHistory(page) {
  const request = ++historySerial
  Object.assign(history, { loading: true, page, list: [], error: '' })
  try {
    const res = await fetchBaselineTasks(page)
    if (request === historySerial) Object.assign(history, { list: res.list, total: Number(res.total) })
  } catch (e) {
    if (request === historySerial) history.error = e.message || '核查记录读取失败'
  } finally { if (request === historySerial) history.loading = false }
}
function selectTask(id) {
  history.visible = false
  selectedId.value = id
  task.value = null
  rows.value = []
  return load()
}
async function load() {
  const request = ++serial
  clearTimeout(timer)
  loading.value = true
  loadError.value = ''
  try {
    const result = await fetchBaselineSummary(selectedId.value)
    if (request !== serial) return
    rows.value = result.rows
    task.value = result.task
    catStats.value = []
    const id = result.rows[0]?.taskId
    if (id) {
      const stats = await fetchBaselineCategoryStats(id)
      if (request === serial) catStats.value = stats
    }
  } catch (e) {
    if (request === serial) loadError.value = e.message || '核查结果加载失败'
  } finally {
    if (request === serial) {
      loading.value = false
      if ([0, 1].includes(Number(task.value?.status))) timer = setTimeout(load, 5000)
    }
  }
}
async function refresh() {
  load()
  matrixError.value = ''
  try { matrix.value = await fetchBaselineOsMatrix() }
  catch (e) { matrix.value = null; matrixError.value = e.message || '模板覆盖读取失败' }
}
onMounted(refresh)
onUnmounted(() => { ++serial; ++historySerial; clearTimeout(timer) })
</script>

<style scoped>
.panel p,.el-table p,.results small { color:#60757d; font-size:13px; line-height:1.7; margin:6px 0; }
.uncovered { margin-bottom:16px; border-left:3px solid #e6a337; }
.results { display:flex; flex-wrap:wrap; gap:10px; margin:16px 0; }
.results > div { background:#f2f8f7; border-radius:8px; font-size:13px; padding:12px 16px; }
.results b { color:#08796e; font-size:19px; margin-left:8px; }
.results small { display:block; margin:0; }
.baseline-page,.baseline-page .panel{min-width:0}
</style>
