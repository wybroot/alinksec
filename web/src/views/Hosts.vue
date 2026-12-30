<template>
  <header class="page-intro">
    <div><h1>主机管理</h1><p>{{ refreshError ? '上次刷新失败，保留最近一次结果' : updated ? '更新于 ' + updated + '　·　每 3 秒自动刷新' : '正在读取主机状态' }}</p></div>
    <div class="page-actions">
      <el-button v-if="canManageProcess" @click="openGroupMgr"><el-icon><FolderOpened /></el-icon>管理分组</el-button>
      <el-button @click="router.push('/system')">Agent 升级</el-button>
      <AgentEnrollment v-if="getUser()?.role === 'admin'" :groups="groups" @refresh-groups="reloadGroups" />
    </div>
  </header>
  <div class="panel data-strip">
    <div><span><el-icon><Monitor /></el-icon>{{ query || groupFilter != null || statusFilter ? '筛选结果' : '纳管主机' }}</span><b>{{ summary.total ?? '—' }}</b></div>
    <div><span><el-icon><CircleCheck /></el-icon>在线</span><b style="color:#087f76">{{ summary.online ?? '—' }}</b></div>
    <div><span><el-icon><SwitchButton /></el-icon>离线</span><b>{{ summary.offline ?? '—' }} <small>待激活 {{ summary.pending ?? '—' }}</small></b></div>
    <div><span><el-icon><Folder /></el-icon>未分组</span><b>{{ summary.ungrouped ?? '—' }}</b></div>
  </div>
  <div class="panel inventory">
    <div class="toolbar filters">
      <el-input v-model="query" placeholder="主机名 / IP 搜索" clearable>
        <template #prefix><el-icon><Search /></el-icon></template></el-input>
      <el-select v-model="statusFilter" placeholder="全部状态" clearable>
        <el-option label="在线" value="online" /><el-option label="离线" value="offline" />
        <el-option label="隔离中" value="isolating" /><el-option label="已隔离" value="isolated" />
        <el-option label="隔离状态待确认" value="isolation_unknown" /><el-option label="解除中" value="restoring" /><el-option label="隔离失败" value="isolate_failed" />
        <el-option label="解除失败" value="restore_failed" /><el-option label="待激活" value="pending" /></el-select>
      <el-select v-model="groupFilter" placeholder="全部分组" clearable filterable>
        <el-option label="未分组" :value="0" />
        <el-option v-for="g in groups" :key="g.id" :label="g.name" :value="g.id" /></el-select>
      <el-button link @click="query = ''; statusFilter = ''; groupFilter = null">重置</el-button>
      <div class="spacer"></div>
      <el-button :loading="loading" @click="loadHosts(); reloadGroups()"><el-icon><Refresh /></el-icon>刷新</el-button>
    </div>
    <el-alert v-if="refreshError" type="warning" :title="refreshError" :closable="false" />
    <div v-if="canManageProcess && selectedHosts.length" class="toolbar">
      <span>已选 {{ selectedHosts.length }} 台主机</span>
      <el-button type="primary" plain @click="openMove('batch')">批量分组</el-button>
      <el-button link @click="selectedHosts = []">清空选择</el-button>
    </div>
    <el-table v-loading="loading" :data="hosts" :empty-text="refreshError ? '未能读取主机' : query || groupFilter != null || statusFilter ? '没有符合条件的主机' : '暂无主机，请先安装 Agent'" stripe>
      <HostSelectionColumn v-if="canManageProcess" v-model="selectedHosts" :rows="hosts" />
      <el-table-column label="主机 / 地址" min-width="170">
        <template #default="{ row }">
          <button class="host-action" @click="openHost(row)">{{ row.host || row.agentId }}</button>
          <div class="subline mono">{{ row.ip }}</div>
        </template>
      </el-table-column>
      <el-table-column label="连接 / 心跳" width="122">
        <template #default="{ row }">
          <span class="connection" :class="row.connectionStatus">{{ hostStatusLabel(row.connectionStatus) }}</span>
          <div class="subline">{{ row.hb }}</div>
          <el-tooltip v-if="row.isolationStatus !== 'normal' || row.isolationAutomatic" :disabled="!row.isolationError" :content="row.isolationError">
            <el-tag size="small" :type="hostTagType(row.isolationStatus)">{{ row.isolationAutomatic && row.isolationStatus === 'normal' ? '已自动解除' : hostStatusLabel(row.isolationStatus) }}</el-tag>
          </el-tooltip>
        </template>
      </el-table-column>
      <el-table-column label="系统 / 分组" min-width="134">
        <template #default="{row}">{{ row.os }}<div class="subline">{{ row.arch }} · {{ row.groupId == null ? '未分组' : row.group }}</div></template>
      </el-table-column>
      <el-table-column label="CPU / 内存" width="144">
        <template #default="{row}">
          <div v-if="fresh(row)" class="usage">
            <div v-for="[label, value] in [['CPU', row.sample.cpu_percent], ['内存', row.sample.mem_percent]]" :key="label">
              {{ label }}<meter min="0" max="100" :value="validPercent(value) ? value : 0" :class="{missing:!validPercent(value)}" />{{ percent(value) }}
            </div>
          </div>
          <span v-else class="subline">{{ row.sample ? '采样已过期' : '等待采样' }}</span>
        </template>
      </el-table-column>
      <el-table-column label="资产采集" width="138">
        <template #default="{row}">
          <button class="plain-link" @click="openHost(row, 'assets')">{{ row.completed ?? '—' }}/6 类完成</button>
          <div class="subline">软件 {{ row.softwareCount ?? '—' }} · 端口 {{ row.portCount ?? '—' }}</div>
        </template>
      </el-table-column>
      <el-table-column label="Agent / 特征库" min-width="126" show-overflow-tooltip>
        <template #default="{row}">{{ row.ver }} <span class="inline-state">· 策略{{ row.protect ? '开启' : '关闭' }}</span>
          <div class="subline">{{ row.virusDbVersion || '未上报版本' }}</div>
        </template>
      </el-table-column>
      <el-table-column label="待处置" width="80">
        <template #default="{row}"><el-button link :type="row.alertCount ? 'danger' : 'info'" @click="router.push({path:'/alerts',query:{agentId:row.agentId}})">{{ row.alertCount }} 条</el-button></template>
      </el-table-column>
      <el-table-column label="操作" :width="narrow ? 78 : 132" fixed="right">
        <template #default="{ row }">
          <el-button link type="primary" size="small" @click="openHost(row)">详情</el-button>
          <el-button v-if="canManageProcess && !narrow && canIsolate(row)" link type="danger" size="small" :loading="busyIsolation === row.agentId" @click="isolate(row, true)">隔离</el-button>
          <el-button v-if="canManageProcess && !narrow && canRestore(row)" link type="success" size="small" :loading="busyIsolation === row.agentId" @click="isolate(row, false)">解除</el-button>
          <el-button v-if="!narrow && getUser()?.role === 'admin'" link type="warning" size="small" @click="armUninstall(row)">卸载</el-button>
        </template>
      </el-table-column>
    </el-table>
    <div style="display:flex;justify-content:flex-end;margin-top:12px">
      <el-pagination v-model:current-page="page" background layout="prev, pager, next" :pager-count="narrow ? 5 : 7"
        :total="total" :page-size="pageSize" @current-change="loadHosts" /></div>
  </div>

  <!-- 主机详情抽屉 -->
  <el-drawer v-model="drawer" :title="curHost.host" class="host-drawer" size="min(930px, 100vw)" destroy-on-close @closed="disposeChart">
    <div v-if="curHost.agentId" ref="profileRoot">
      <div class="profile">
        <div class="profile-id"><el-icon><Monitor /></el-icon><div><strong>{{ curHost.ip }}</strong><span>{{ curHost.os }}　{{ curHost.arch }}</span></div></div>
        <div><span>系统运行时间</span><strong>{{ uptime(curHost.uptime) }}</strong></div>
        <div><span>系统进程</span><strong>{{ curHost.liveProcesses ?? '—' }}</strong></div>
        <div><span>CPU / 内存</span><strong>{{ percent(curHost.sample?.cpu_percent) }} / {{ percent(curHost.sample?.mem_percent) }}</strong></div>
      </div>
      <p class="snapshot-time">{{ curHost.sample ? '最近采样　' + localTime(curHost.sample.sampled_at) : '等待心跳采样' }}{{ curHost.sample && !fresh(curHost) ? '　·　历史快照' : '' }}</p>
      <div class="profile-tools">
        <el-button link type="primary" :loading="resourcesPending" @click="refreshResources">刷新主机状态</el-button>
        <el-button link type="primary" @click="router.push({ path: '/virus', query: { agentId: curHost.agentId } })">查看本机检出</el-button>
        <span v-if="resourcesFailed" role="alert">状态刷新失败，版本与回执可能已过期</span>
      </div>
      <HostUpdate v-if="canManageProcess" :key="curHost.agentId" :host="curHost" />
      <nav class="asset-links">
        <button v-for="[key,label,n] in assetNav" :key="key" @click="jump(key)">{{ label }} <span>{{ n }}</span></button>
      </nav>
      <div data-block="overview" class="host-graph">
        <h4>近 1 小时资源趋势 <span>{{ trendLabel }}</span></h4><div ref="miniEl" style="height:172px"></div>
      </div>
      <HostHardware :key="detailVersion" :hardware="softwareInventory.hardware" :resources="softwareInventory.resources"
        :online="curHost.connectionStatus === 'online'" :now="resourcesNow" :windows="Number(softwareInventory.os_type) === 2"
        :failed="resourcesFailed" />
      <button v-if="peakDisk" class="peak-disk" type="button" @click="jump('disks')">
        <span>已采集挂载点中使用率最高 <b>{{ peakDisk.mount }}</b></span>
        <strong :class="{ warning: peakDisk.usage >= 90 }">{{ percent(peakDisk.usage) }}</strong>
        <span>已用 {{ formatAssetBytes(peakDisk.used_bytes) }} / {{ formatAssetBytes(peakDisk.total_bytes) }}</span>
        <span>{{ diskSnapshot?.status === 'complete' ? '采集于' : '历史记录' }} {{ localTime(diskSnapshot?.succeeded_collected_at) }}</span>
        <b>查看挂载 →</b>
      </button>
      <el-descriptions class="host-attributes" :column="narrow ? 1 : 2" :label-width="narrow ? 90 : 114" border size="small">
        <el-descriptions-item label="系统内核">{{ curHost.kernel || '未上报' }}</el-descriptions-item>
        <el-descriptions-item label="首次注册">{{ localTime(softwareInventory.created_at) }}</el-descriptions-item>
        <el-descriptions-item label="Agent ID" :span="2"><span class="mono">{{ curHost.agentId }}</span></el-descriptions-item>
        <el-descriptions-item label="注册 IP">{{ curHost.ip }}</el-descriptions-item>
        <el-descriptions-item label="所属分组">
          <el-select v-if="canManageProcess" v-model="curHostGroupId" clearable placeholder="未分组" size="small" style="width:190px" :disabled="savingHostGroup" @change="onAssignHostGroup">
            <el-option v-for="g in groups" :key="g.id" :label="g.name" :value="g.id" />
          </el-select>
          <span v-else>{{ curHost.group || '—' }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="操作系统">{{ curHost.os }} · {{ curHost.arch }}</el-descriptions-item>
        <el-descriptions-item label="Agent 版本">{{ curHost.ver }}（策略 {{ hostPolicyVersion }}）</el-descriptions-item>
        <el-descriptions-item label="特征库版本">
          <div>{{ hostVirusDbVersion }}</div>
          <div style="font-size:12px;color:#64748b">最近更新：{{ signatureUpdateSummary }}</div>
        </el-descriptions-item>
        <el-descriptions-item label="Agent 资源自适应">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
            <el-tag size="small" :type="agentResourceSummary.tagType">{{ agentResourceSummary.statusLabel }}</el-tag>
            <span style="font-size:12px;color:#64748b">{{ agentResourceSummary.samplingLabel }} · {{ agentResourceSummary.backoffLabel }}</span>
          </div>
          <div v-if="agentResourceSummary.detailText" style="font-size:12px;color:#64748b;margin-top:4px">{{ agentResourceSummary.detailText }}</div>
        </el-descriptions-item>
        <el-descriptions-item label="配置防篡改">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
            <el-tag size="small" :type="configIntegritySummary.tagType">{{ configIntegritySummary.label }}</el-tag>
          </div>
          <div v-if="configIntegritySummary.detailText" style="font-size:12px;color:#64748b;margin-top:4px">{{ configIntegritySummary.detailText }}</div>
        </el-descriptions-item>
        <el-descriptions-item label="隔离保护">{{ curHost.isolationContract === 1 ? '管理通道失联 10 秒后自动解除' : '当前 Agent 不支持安全隔离，请升级并使用原生服务' }}</el-descriptions-item>
        <el-descriptions-item v-if="curHost.isolationError" label="隔离说明">{{ curHost.isolationError }}</el-descriptions-item>
        <el-descriptions-item label="状态">连接 {{ hostStatusLabel(curHost.connectionStatus) }} · 隔离 {{ hostStatusLabel(curHost.isolationStatus) }} · 心跳 {{ curHost.hb }}</el-descriptions-item>
        <el-descriptions-item label="身份与证书">
          <div style="font-size:12px;line-height:1.7">
            <div>序列号：<span class="mono">{{ identityInfo.cert_serial || '未记录' }}</span></div>
            <div v-if="identityInfo.pending_cert_serial">待激活序列号：<span class="mono">{{ identityInfo.pending_cert_serial }}</span></div>
            <div>有效期至：{{ formatCertExpiry(identityInfo.cert_expires_at) }}</div>
            <div>在线换证能力：{{ canRotateHostCert(identityInfo) ? '支持（CSR 在线轮换）' : '不支持（需升级或使用恢复注册码）' }}</div>
            <div v-if="identityInfo.revoke_reason" style="color:#dc2626">吊销/变更原因：{{ identityInfo.revoke_reason }}</div>
          </div>
        </el-descriptions-item>
      </el-descriptions>
      <div class="panel" style="margin-top:14px;box-shadow:none;border:1px solid #eef2f7">
        <h4>本机待处置
          <el-button v-if="curHost.agentId" link type="primary" size="small" style="float:right" @click="router.push({ path: '/alerts', query: { agentId: curHost.agentId } })">查看主机告警</el-button>
        </h4>
        <p style="font-size:12px;line-height:2">
          待处置安全告警 {{ curHost.alertCount || 0 }} 条<br />
          最近事件：{{ curHost.lastEvt || '无' }}</p>
      </div>
      <div class="page-actions" style="margin-top:14px">
        <el-button size="small" @click="openHost(curHost)">刷新资产</el-button>
        <el-button size="small" v-if="narrow && getUser()?.role === 'admin'" @click="armUninstall(curHost)">卸载</el-button>
        <el-button v-if="canManageProcess" size="small" :loading="busyAction === 'collect'" @click="doCollect">立即采集</el-button>
        <el-button v-if="canManageProcess" size="small" :loading="busyAction === 'scan'" @click="doQuickScan">病毒快扫</el-button>
        <el-button v-if="canManageProcess" size="small" type="warning" plain @click="openIpAction('block_ip')">封禁 IP</el-button>
        <el-button v-if="canManageProcess" size="small" plain @click="openIpAction('unblock_ip')">解封 IP</el-button>
        <el-button v-if="getUser()?.role==='admin'" size="small" @click="maintenance(curHost)">计划维护</el-button>
        <el-button v-if="getUser()?.role==='admin' && canRotateHostCert(identityInfo)" size="small" type="primary" plain :loading="busyAction === 'rotate'" @click="doRotateCert(curHost)">轮换证书</el-button>
        <el-button v-if="getUser()?.role==='admin'" size="small" type="warning" plain :loading="busyAction === 'recovery'" @click="doRecoveryToken(curHost)">恢复注册码</el-button>
        <el-button v-if="getUser()?.role==='admin'" size="small" type="danger" plain :loading="busyAction === 'revoke'" @click="doRevokeHost(curHost)">吊销身份</el-button>
        <el-button size="small" type="danger" v-if="canManageProcess && canIsolate(curHost)" :loading="busyIsolation === curHost.agentId" @click="isolate(curHost, true)">隔离主机</el-button>
        <el-button size="small" type="success" v-if="canManageProcess && canRestore(curHost)" :loading="busyIsolation === curHost.agentId" @click="isolate(curHost, false)">解除隔离</el-button>
      </div>
      <el-alert v-if="assetError" type="error" :closable="false" :title="assetError" />
      <AssetCollectionStatus data-block="assets" :collections="softwareInventory.collections || []" />
      <section class="container-assets" data-block="software">
        <h4>软件清单 <span v-if="softwareTotalDisplay != null">{{ softwareTotalDisplay }}</span></h4>
        <el-alert :type="softwareInventory.software_collection_status === 'complete' ? 'info' : 'warning'"
          :title="inventoryStatusLabel" :closable="false" />
        <p style="font-size:12px;line-height:1.8">
          发行版：{{ softwareInventory.distro_id || '未知' }} · {{ softwareInventory.distro_version || '版本未知' }}<br />
          清单来源：{{ softwareInventory.software_inventory_source || '未知' }}<br />
          最近成功采集：{{ softwareInventory.software_succeeded_at || '暂无完整采集记录' }}
        </p>
        <div v-if="curHost.agentId" style="display:flex;gap:8px;align-items:center;margin:8px 0">
          <el-input v-model="softwareKeyword" size="small" clearable placeholder="按包名筛选软件" style="max-width:220px" @keyup.enter="searchSoftware" @clear="searchSoftware" />
          <el-button size="small" :loading="softwareLoading" @click="searchSoftware">筛选</el-button>
        </div>
        <el-alert v-if="softwareError" type="error" :closable="false" :title="softwareError" style="margin-bottom:8px" />
        <el-table v-if="software.length" :data="software" v-loading="softwareLoading" size="small" max-height="220">
          <el-table-column prop="name" label="软件包" min-width="120" show-overflow-tooltip />
          <el-table-column prop="version" label="完整版本" min-width="140" show-overflow-tooltip />
          <el-table-column prop="source" label="来源" width="85" />
          <el-table-column label="包架构" width="100"><template #default="{ row }">{{ row.architecture || '未知' }}</template></el-table-column>
        </el-table>
        <el-pagination
          v-if="softwareTotal != null && softwareTotal > softwareSize"
          v-model:current-page="softwarePage"
          :page-size="softwareSize"
          :total="softwareTotal"
          size="small"
          layout="total, prev, pager, next"
          style="margin-top:8px"
          @current-change="loadSoftwarePage"
        />
        <div v-else-if="softwareTotal == null && (softwarePage > 1 || software.length >= softwareSize)" style="display:flex;gap:8px;align-items:center;margin-top:8px;font-size:12px">
          <el-button size="small" :disabled="softwarePage <= 1 || softwareLoading" @click="loadSoftwarePage(softwarePage - 1)">上一页</el-button>
          <span>第 {{ softwarePage }} 页</span>
          <el-button size="small" :disabled="software.length < softwareSize || softwareLoading" @click="loadSoftwarePage(softwarePage + 1)">下一页</el-button>
        </div>
        <p v-if="softwareTotal != null && softwareTotal > software.length" style="font-size:12px;color:#64748b">当前第 {{ softwarePage }} 页（每页 {{ softwareSize }} 条，共 {{ softwareTotal }} 条）。</p>
        <el-empty v-if="!software.length && !softwareError" :image-size="48"
          :description="softwareInventory.software_collection_status === 'complete' ? '完整采集结果为空' : '暂无可用软件清单'" />
      </section>
      <section class="container-assets" data-block="containers">
        <h4>本机容器与工作负载 <span>{{ containers.length }}</span></h4>
        <el-table v-if="containers.length" :data="containers" size="small" max-height="220">
          <el-table-column prop="name" label="容器" min-width="110" show-overflow-tooltip />
          <el-table-column label="来源" width="86"><template #default="{ row }"><el-tag size="small" effect="plain">{{ row.orchestrator === 'kubernetes' ? 'K8s' : 'Docker' }}</el-tag></template></el-table-column>
          <el-table-column prop="image" label="镜像" min-width="145" show-overflow-tooltip />
          <el-table-column prop="status" label="状态" min-width="110" show-overflow-tooltip />
          <el-table-column label="风险" min-width="120" show-overflow-tooltip><template #default="{ row }"><el-tag v-if="row.risky" size="small" type="danger">{{ riskReasons(row) }}</el-tag><span v-else>—</span></template></el-table-column>
          <el-table-column label="端口" min-width="110" show-overflow-tooltip>
            <template #default="{ row }">{{ (row.ports || []).join(', ') || '—' }}</template>
          </el-table-column>
        </el-table>
        <el-empty v-else :image-size="48" :description="emptyAssets('containers', '完整采集结果中未发现本机容器或工作负载')" />
      </section>
      <section class="container-assets" data-block="processes">
        <h4>本机进程 <span>{{ visibleProcesses.length }} / {{ softwareInventory.process_count ?? processes.length }}</span></h4>
        <p v-if="softwareInventory.process_count > processes.length && !failedAssets.includes('processes')" class="subline">按内存占用展示前 {{ processes.length }} 条，仅在已加载的进程中搜索。</p>
        <el-input v-model="processFilter" placeholder="搜索进程名、PID、用户或路径" clearable style="max-width:360px;margin-bottom:12px" />
        <el-table v-if="processes.length" :data="visibleProcesses" size="small" max-height="370" empty-text="没有匹配的进程">
          <el-table-column prop="pid" label="PID" width="76" />
          <el-table-column prop="name" label="进程" min-width="110" show-overflow-tooltip />
          <el-table-column prop="username" label="用户" min-width="90" show-overflow-tooltip />
          <el-table-column prop="exe" label="路径" min-width="150" show-overflow-tooltip />
          <el-table-column prop="cmdline" label="命令行（已脱敏）" min-width="180" show-overflow-tooltip />
          <el-table-column label="启动时间" width="160" show-overflow-tooltip>
            <template #default="{ row }">
              {{ Number(row.create_time_ms) > 0 ? new Date(Number(row.create_time_ms)).toLocaleString() : '未上报' }}
            </template>
          </el-table-column>
          <el-table-column label="RSS" width="86">
            <template #default="{ row }">
              {{ Math.round((Number(row.rss_bytes) || 0) / 1024 / 1024) }} MB
            </template>
          </el-table-column>
          <el-table-column v-if="canManageProcess" label="人工处置" width="110" fixed="right">
            <template #default="{ row }">
              <el-tooltip :disabled="killCheck(row).allowed && !killCheck(row).stale" :content="killCheck(row).reason">
                <span>
                  <el-button link type="danger" size="small" :disabled="!killCheck(row).allowed" :loading="killingPid === row.pid" @click="doKillProcess(row)">终止进程</el-button>
                </span>
              </el-tooltip>
            </template>
          </el-table-column>
        </el-table>
        <p v-if="Number(softwareInventory.process_count || 0) > processes.length || processes.length === 500" style="font-size:12px">当前展示按内存降序前 500 条（共 {{ softwareInventory.process_count || '≥500' }} 条）。</p>
        <el-empty v-else-if="!processes.length" :image-size="48" :description="emptyAssets('processes', '完整采集结果中未发现本机进程')" />
        <div style="margin-top:10px">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
            <span style="font-size:12px;font-weight:600">本机安全处置指令记录</span>
            <el-button link type="primary" size="small" :loading="protectActionsLoading" @click="refreshProtectActions">刷新处置状态</el-button>
          </div>
          <el-table v-if="protectActions.length" :data="protectActions" size="small" max-height="180">
            <el-table-column prop="cmd_id" label="指令编号" width="115" show-overflow-tooltip />
            <el-table-column label="动作 / 目标" min-width="140" show-overflow-tooltip>
              <template #default="{ row }">{{ formatProtectActionLabel(row.action) }} · {{ row.target || '—' }}<span v-if="Number(row.duration_sec) > 0">（{{ row.duration_sec }}s）</span></template>
            </el-table-column>
            <el-table-column prop="operator" label="操作人" width="84" show-overflow-tooltip>
              <template #default="{ row }">{{ row.operator || '系统' }}</template>
            </el-table-column>
            <el-table-column label="指令状态" width="110">
              <template #default="{ row }">
                <el-tag size="small" :type="commandStatusMeta(row.status).type">{{ commandStatusMeta(row.status).label }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="回执 / 原因" min-width="150" show-overflow-tooltip>
              <template #default="{ row }">
                <span>{{ row.result_message || row.reason || '—' }}</span>
                <span v-if="row.late_ack" style="color:#d97706">（迟到回执：{{ row.late_ack.stage }} {{ row.late_ack.message || '' }}）</span>
              </template>
            </el-table-column>
          </el-table>
          <p v-else style="font-size:12px;color:#64748b">暂无安全处置指令记录。</p>
        </div>
      </section>
      <section class="container-assets" data-block="ports">
        <h4>监听端口 <span>{{ ports.length }}</span></h4>
        <el-table v-if="ports.length" :data="ports" size="small" max-height="180">
          <el-table-column prop="protocol" label="协议" width="76" />
          <el-table-column prop="port" label="端口" width="76" />
          <el-table-column prop="bind_addr" label="绑定地址" min-width="120" show-overflow-tooltip />
          <el-table-column prop="process" label="所属进程" min-width="130" show-overflow-tooltip />
        </el-table>
        <el-empty v-else :image-size="48" :description="emptyAssets('ports', '完整采集结果中未发现监听端口')" />
      </section>
      <section class="container-assets" data-block="disks">
        <h4>磁盘与挂载 <span>{{ disks.length }}</span></h4>
        <el-table v-if="disks.length" :data="disks" size="small" max-height="220">
          <el-table-column prop="mount" label="挂载点" min-width="130" show-overflow-tooltip />
          <el-table-column label="使用率" min-width="150">
            <template #default="{row}"><el-progress v-if="diskUsage(row) != null"
              :percentage="Math.round(diskUsage(row))" :color="diskUsage(row) >= 90 ? '#d78120' : '#108978'" /><span v-else>未知</span></template>
          </el-table-column>
          <el-table-column prop="fs_type" label="文件系统" width="100" />
          <el-table-column label="总容量" width="100"><template #default="{ row }">{{ formatAssetBytes(row.total_bytes) }}</template></el-table-column>
          <el-table-column label="已用" width="100"><template #default="{ row }">{{ formatAssetBytes(row.used_bytes) }}</template></el-table-column>
        </el-table>
        <el-empty v-else :image-size="48" :description="emptyAssets('disks', '完整采集结果中未发现磁盘挂载')" />
      </section>
      <section class="container-assets" data-block="accounts">
        <h4>本机账户 · {{ accounts.length }} 个 <el-checkbox v-model="riskyOnly">仅看高风险账户（{{ riskyAccounts.length }}）</el-checkbox></h4>
        <el-table v-if="accounts.length" :data="riskyOnly ? riskyAccounts : accounts" size="small" max-height="320" empty-text="当前记录中未发现高风险账户">
          <el-table-column prop="name" label="账户" min-width="110" show-overflow-tooltip />
          <el-table-column prop="uid" label="UID" width="76" />
          <el-table-column prop="shell" label="Shell" min-width="120" show-overflow-tooltip />
          <el-table-column prop="risky_reason" label="风险原因" min-width="180" show-overflow-tooltip>
            <template #default="{ row }"><el-tag v-if="row.risky" type="danger" size="small">{{ row.risky_reason || '风险账户' }}</el-tag><span v-else>—</span></template>
          </el-table-column>
        </el-table>
        <el-empty v-else :image-size="48" :description="emptyAssets('accounts', '完整采集结果中未发现本机账户')" />
      </section>
    </div>
  </el-drawer>

  <el-dialog v-model="ipActionDlg.visible" :title="ipActionDlg.action === 'block_ip' ? '人工封禁来源 IP' : '人工解封来源 IP'" width="min(460px, calc(100vw - 24px))">
    <el-form label-position="top">
      <el-form-item label="目标 IP（单个 IPv4 或 IPv6，自动拦截回环/管理端 IP）" required>
        <el-input v-model="ipActionDlg.target" placeholder="如：203.0.113.55" />
      </el-form-item>
      <el-form-item v-if="ipActionDlg.action === 'block_ip'" label="封禁时长（秒，60 至 86400，到期自动解除）">
        <el-input-number v-model="ipActionDlg.durationSec" :min="60" :max="86400" :step="300" style="width:100%" />
      </el-form-item>
      <el-form-item label="处置原因" required>
        <el-input v-model="ipActionDlg.reason" maxlength="256" placeholder="如：异常扫描源临时封禁，工单 SEC-204" />
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="ipActionDlg.visible = false">取消</el-button>
      <el-button type="primary" :loading="ipActionDlg.busy" @click="submitIpAction">{{ ipActionDlg.action === 'block_ip' ? '下发封禁' : '下发解封' }}</el-button>
    </template>
  </el-dialog>

  <el-dialog v-model="groupDlg.visible" title="主机分组管理" destroy-on-close width="min(800px, 96vw)">
    <div style="display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap">
      <el-input v-model="groupDlg.name" placeholder="分组名称（如：核心生产区）" maxlength="64" style="flex:1;min-width:160px" />
      <el-input v-model="groupDlg.description" placeholder="说明（选填）" maxlength="256" style="flex:1;min-width:160px" />
      <el-button type="primary" :loading="groupDlg.busy" @click="submitCreateGroup">新建分组</el-button>
    </div>
    <el-table :data="groups" size="small" stripe empty-text="暂无主机分组">
      <el-table-column prop="name" label="分组名" min-width="140" />
      <el-table-column prop="description" label="说明" min-width="160" show-overflow-tooltip>
        <template #default="{ row }">{{ row.description || '—' }}</template>
      </el-table-column>
      <el-table-column prop="hostCount" label="主机数" width="76" />
      <el-table-column label="操作" width="210" fixed="right">
        <template #default="{ row }">
          <el-button link type="primary" size="small" :disabled="groupDlg.busy" @click="openMove('add', row)">添加主机</el-button>
          <el-button link type="primary" size="small" :disabled="groupDlg.busy" @click="openMove('remove', row)">管理成员</el-button>
          <el-button link type="danger" size="small" :disabled="groupDlg.busy" @click="submitDeleteGroup(row)">删除</el-button>
        </template>
      </el-table-column>
    </el-table>
  </el-dialog>
  <HostGroupMove v-if="move" v-bind="move" :groups="groups" @close="move = null" @refresh="refreshMembership" />
</template>

<script setup>
import { computed, onMounted, onBeforeUnmount, reactive, ref, nextTick, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { parseTimestamp, heartbeatSeries, percent, uptime, recentResources, validPercent, diskUsage, busiestMount } from '../utils/hostTelemetry'
import * as echarts from 'echarts'
import HostUpdate from '../components/HostUpdate.vue'
import HostHardware from '../components/HostHardware.vue'
import HostGroupMove from '../components/HostGroupMove.vue'
import HostSelectionColumn from '../components/HostSelectionColumn.vue'
import AgentEnrollment from '../components/AgentEnrollment.vue'
import AssetCollectionStatus from '../components/AssetCollectionStatus.vue'
import { assetCategories, collectionEmptyLabel, formatAssetBytes } from '../utils/asset-collection'
import { canRotateHostCert, formatCertExpiry } from '../utils/hostIdentity'
import { commandStatusMeta, formatAgentResourceSummary, formatConfigIntegritySummary, formatProtectActionLabel, formatSignatureUpdateStatus, processKillEligibility, validateManualBlockIpInput } from '../utils/hostOperations'
import { getUser, setHostMaintenance, fetchHosts, fetchHostState, fetchGroups, createHostGroup, deleteHostGroup, assignHostGroup, fetchHostOverview, fetchVirusVersions, hasVirusSignatures, fetchHostDetail, fetchHostSoftware, fetchHostIdentity, rotateHostCert, revokeHostIdentity, createRecoveryEnrollToken, fetchHostMetrics, armUninstallToken, collectNow, isolateHost, createVirusTask, protectAction, fetchProtectActions } from '../api'
async function maintenance(host){
 try{const {value}=await ElMessageBox.prompt('维护期间抑制离线告警，最长86400秒；输入0结束维护。','计划维护',{inputValue:'3600',inputPattern:/^\d{1,5}$/,inputErrorMessage:'请输入0到86400秒'});await setHostMaintenance(host.agentId,Number(value));ElMessage.success('维护窗口已更新')}catch(e){if(e?.message)ElMessage.error(e.message)}
}

import { hostTagType, hostStatusLabel, AX } from '../utils/format'

const route = useRoute()
const router = useRouter()

// 数据源：GET /api/hosts → t_agent（注册/心跳/策略版本均来自 Agent 实采）
const hosts = reactive([])
const groups = ref([])
const query = ref(typeof route.query?.keyword === 'string' ? route.query.keyword : '')
const statusFilter = ref('')
const groupFilter = ref(null)
const curHostGroupId = ref(null)
const savingHostGroup = ref(false)
const groupDlg = reactive({ visible: false, name: '', description: '', busy: false })
const refreshGroups = async () => {
  groups.value = await fetchGroups()
}
const selectedHosts = ref([])
const move = ref(null)
const reloadGroups = async () => {
  try { await refreshGroups() } catch (e) { ElMessage.error(e.message || '读取主机分组失败') }
}
function openMove(mode, group) {
  move.value = { mode, group, initial: selectedHosts.value }
  if (mode === 'batch') reloadGroups()
}
function refreshMembership() {
  selectedHosts.value = []
  reloadGroups()
  loadHosts()
}
const openGroupMgr = async () => {
  groupDlg.name = ''
  groupDlg.description = ''
  groupDlg.visible = true
  await reloadGroups()
}
const submitCreateGroup = async () => {
  const name = groupDlg.name.trim()
  if (!name) return ElMessage({ message: '请输入分组名称', type: 'warning' })
  groupDlg.busy = true
  try {
    await createHostGroup(name, groupDlg.description.trim())
    groupDlg.name = ''
    groupDlg.description = ''
    await refreshGroups()
    ElMessage({ message: `已创建主机组「${name}」`, type: 'success', duration: 2000 })
  } catch (e) {
    ElMessage({ message: e?.message || '创建主机组失败', type: 'error' })
  } finally {
    groupDlg.busy = false
  }
}
const submitDeleteGroup = async (row) => {
  try {
    await ElMessageBox.confirm(`确认删除主机组「${row.name}」？组内主机将恢复为未分组。有可用注册码或定时报表引用时无法删除。`, '删除主机组', { type: 'warning' })
  } catch { return }
  groupDlg.busy = true
  try {
    await deleteHostGroup(row.id)
    selectedHosts.value = []
    if (groupFilter.value === row.id) groupFilter.value = null
    if (curHostGroupId.value === row.id) { curHostGroupId.value = null; curHost.groupId = null; curHost.group = '—' }
    await Promise.all([refreshGroups(), loadHosts()])
    ElMessage({ message: `已删除主机组「${row.name}」`, type: 'success', duration: 2000 })
  } catch (e) {
    ElMessage({ message: e?.message || '删除主机组失败', type: 'error' })
  } finally {
    groupDlg.busy = false
  }
}
const onAssignHostGroup = async (nextId) => {
  if (!curHost.agentId) return
  const normalized = nextId === '' || nextId === undefined ? null : nextId
  savingHostGroup.value = true
  try {
    const res = await assignHostGroup(curHost.agentId, normalized)
    selectedHosts.value = selectedHosts.value.filter(h => h.agentId !== curHost.agentId)
    curHost.groupId = res?.group_id ?? normalized
    curHost.group = res?.group_name || '—'
    curHostGroupId.value = curHost.groupId
    await Promise.all([refreshGroups(), loadHosts(true)])
    ElMessage({ message: curHost.groupId ? `已归入分组「${curHost.group}」` : '已移出分组', type: 'success', duration: 1800 })
  } catch (e) {
    curHostGroupId.value = curHost.groupId ?? null
    ElMessage({ message: e?.message || '更新主机分组失败', type: 'error' })
  } finally {
    savingHostGroup.value = false
  }
}
const page = ref(1)
const pageSize = 20
const total = ref(0)
const loading = ref(false)
const drawer = ref(false)
const curHost = reactive({})
const containers = ref([])
const processes = ref([])
const ports = ref([])
const disks = ref([])
const peakDisk = computed(() => busiestMount(disks.value))
const diskSnapshot = computed(() => softwareInventory.value.collections?.find(c => c.category === 'disks'))
const assetError = ref('')
const failedAssets = ref([])
const accounts = ref([]), riskyOnly = ref(false), processFilter = ref('')
const riskyAccounts = computed(() => accounts.value.filter(a => a.risky))
const visibleProcesses = computed(() => {
  const key = processFilter.value.trim().toLowerCase()
  return key ? processes.value.filter(p => [p.name, p.pid, p.username, p.exe].some(x => String(x ?? '').toLowerCase().includes(key))) : processes.value
})
const narrow = ref(window.innerWidth < 740)
const summary = ref({}), updated = ref(''), refreshError = ref('')
const localTime = value => parseTimestamp(value)?.toLocaleString('zh-CN', { hour12: false }) || '—'
const fresh = row => row.connectionStatus === 'online' && row.sample && recentResources(row.sample.sampled_at, resourcesNow.value)
const profileRoot = ref(null)
const assetNav = computed(() => [
  ['overview', '概览'], ['hardware', '硬件与网络'], ['assets', '采集状态'], ['software', '软件', softwareTotalDisplay.value], ['processes', '进程', softwareInventory.value.process_count ?? processes.value.length],
  ['ports', '端口', ports.value.length], ['accounts', '账户', accounts.value.length], ['disks', '磁盘', disks.value.length], ['containers', '容器', containers.value.length],
])
function jump(key) {
  profileRoot.value?.querySelector('[data-block="' + key + '"]')?.scrollIntoView({ block: 'start' })
}
const software = ref([])
const softwarePage = ref(1)
const softwareSize = 100
const softwareTotal = ref(null)
const softwareKeyword = ref('')
const softwareLoading = ref(false)
const softwareError = ref('')
const softwareInventory = ref({})
const protectActions = ref([])
const protectActionsLoading = ref(false)
const killingPid = ref(null)
const ipActionDlg = reactive({ visible: false, action: 'block_ip', target: '', durationSec: 1800, reason: '', busy: false })
const openIpAction = (action) => {
  ipActionDlg.action = action
  ipActionDlg.target = ''
  ipActionDlg.durationSec = 1800
  ipActionDlg.reason = ''
  ipActionDlg.visible = true
}
const submitIpAction = async () => {
  if (!curHost.agentId) return
  const ipErr = validateManualBlockIpInput(ipActionDlg.target)
  if (ipErr) return ElMessage({ message: ipErr, type: 'warning' })
  if (!ipActionDlg.reason.trim()) return ElMessage({ message: '请填写处置原因', type: 'warning' })
  ipActionDlg.busy = true
  try {
    const res = await protectAction(curHost.agentId, ipActionDlg.action, ipActionDlg.target.trim(), ipActionDlg.reason.trim(), {
      durationSec: ipActionDlg.action === 'block_ip' ? Number(ipActionDlg.durationSec) : undefined,
      deadlineSec: 300,
    })
    ipActionDlg.visible = false
    ElMessage({ message: `${ipActionDlg.action === 'block_ip' ? '封禁' : '解封'}指令已创建（${res?.cmdId || '已入队'}），请在处置记录查看回执`, type: 'success', duration: 3000 })
    await refreshProtectActions()
  } catch (e) {
    ElMessage({ message: e?.message || 'IP 处置指令下发失败', type: 'error' })
  } finally {
    ipActionDlg.busy = false
  }
}
const canManageProcess = computed(() => ['admin', 'operator'].includes(getUser()?.role))
const hostPolicyVersion = computed(() => softwareInventory.value?.policy_version || curHost.policyVersion || '未上报')
const hostVirusDbVersion = computed(() => softwareInventory.value?.virus_db_version || curHost.virusDbVersion || '未上报')
const signatureUpdateSummary = computed(() => formatSignatureUpdateStatus(softwareInventory.value?.latest_signature_update))
const agentResourceSummary = computed(() => formatAgentResourceSummary(softwareInventory.value?.agent_resource))
const configIntegritySummary = computed(() => formatConfigIntegritySummary(softwareInventory.value?.config_integrity))
const killCheck = row => processKillEligibility(
  {
    ...curHost,
    processActionContract: softwareInventory.value?.process_action_contract ?? curHost.processActionContract ?? 0,
  },
  row,
  softwareInventory.value?.collections || [],
)
const refreshProtectActions = async () => {
  if (!curHost.agentId) return
  protectActionsLoading.value = true
  try {
    protectActions.value = (await fetchProtectActions(curHost.agentId, 20)) || []
  } catch (e) {
    ElMessage({ message: e?.message || '处置记录刷新失败', type: 'error' })
  } finally {
    protectActionsLoading.value = false
  }
}
const doKillProcess = async (row) => {
  const check = killCheck(row)
  if (!check.allowed) return ElMessage({ message: check.reason, type: 'warning' })
  const staleNote = check.stale ? `\n注意：${check.reason}` : ''
  try {
    const { value: reason } = await ElMessageBox.prompt(
      `将按进程实例绑定终止 PID ${row.pid}（${row.name || '未知进程'}，启动时间 ${new Date(Number(row.create_time_ms)).toLocaleString()}），默认 120 秒派发期限。${staleNote}\n请填写处置原因：`,
      '终止主机进程确认',
      {
        inputPlaceholder: '如：疑似异常进程处置，工单 SEC-101',
        inputValidator: v => (v && v.trim().length >= 2) || '请填写至少 2 字处置原因',
        confirmButtonText: '下发终止',
        cancelButtonText: '取消',
        type: 'warning',
      },
    )
    killingPid.value = row.pid
    const res = await protectAction(curHost.agentId, 'kill', String(row.pid), reason.trim(), {
      processCreateTimeMs: Number(row.create_time_ms),
      processExe: row.exe || '',
      deadlineSec: 120,
    })
    ElMessage({ message: `进程终止指令已创建（${res?.cmdId || '已入队'}），请查看下方处置记录确认回执`, type: 'success', duration: 3000 })
    await refreshProtectActions()
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') {
      ElMessage({ message: e?.message || '终止指令下发失败', type: 'error' })
    }
  } finally {
    killingPid.value = null
  }
}
const softwareTotalDisplay = computed(() => {
  if (softwareTotal.value != null) return softwareTotal.value
  if (softwareInventory.value?.software_count != null) return Number(softwareInventory.value.software_count)
  return software.value.length ? software.value.length : null
})
const hostIdentity = ref(null)
const identityInfo = computed(() => hostIdentity.value || {
  cert_serial: softwareInventory.value.cert_serial || curHost.certSerial || '',
  pending_cert_serial: softwareInventory.value.pending_cert_serial || '',
  cert_expires_at: softwareInventory.value.cert_expires_at ?? null,
  identity_contract: softwareInventory.value.identity_contract ?? curHost.identityContract ?? 0,
  revoke_reason: softwareInventory.value.revoke_reason || '',
  status: softwareInventory.value.status ?? curHost.rawStatus ?? 0,
})
const emptyAssets = (category, label) => failedAssets.value.includes(category)
  ? '此类资产读取失败，请刷新资产重试'
  : collectionEmptyLabel((softwareInventory.value.collections || []).find(state => state.category === category), label)
const inventoryStatusLabel = computed(() => {
  const inventory = softwareInventory.value
  if (inventory.software_collection_status === 'complete') {
    return inventory.software_identity_error ? '软件清单已采集，发行版身份信息不完整' : '软件清单已完整采集'
  }
  if (inventory.software_collection_status === 'failed') return '最近软件采集失败；当前显示上次保留的清单，自动修复已阻断'
  if (inventory.software_collection_status === 'unsupported') return '当前系统的软件采集尚不支持；自动修复已阻断'
  return '软件清单完整性未知，请重新采集后进行自动修复'
})
const riskReasons = row => {
  const value = row.risk_reasons
  if (Array.isArray(value)) return value.join(', ')
  try { return JSON.parse(value || '[]').join(', ') || '风险' } catch { return '风险' }
}
const miniEl = ref(null)
let miniChart = null, chartObserver
const trendLabel = ref('')
let history = [], external = null
function disposeChart() {
  chartObserver?.disconnect()
  miniChart?.dispose()
  miniChart = null
}
function resizeHost() {
  narrow.value = window.innerWidth < 740
}
function renderTrend() {
  if (!drawer.value) return
  const sample = curHost.sample
  if (sample) {
    history = history.filter(p => p.sampled_at > Date.now() - 3600000)
    if (!history.length || history.at(-1).sampled_at < sample.sampled_at) {
      if (history.length && Math.floor(history.at(-1).sampled_at / 60000) === Math.floor(sample.sampled_at / 60000)) history.pop()
      history.push(sample)
    }
  }
  const local = heartbeatSeries(history)
  trendLabel.value = external ? 'VictoriaMetrics' : local.cpu.some(n => n != null) || local.mem.some(n => n != null) ? '心跳采样 · 每分钟最近值' : '暂无采样，等待上报'
  renderMiniChart(external || local)
}

const metricPoints = (metrics = {}) => {
  const values = result => new Map((result?.[0]?.values || [])
    .filter(([ts, v]) => Number.isFinite(Number(ts)) && v != null && v !== '' && validPercent(Number(v)))
    .map(([ts, value]) => [Number(ts), Number(value)]))
  const cpu = values(metrics.cpu)
  const mem = values(metrics.mem)
  const timestamps = [...new Set([...cpu.keys(), ...mem.keys()])].sort((a, b) => a - b)
  return {
    labels: timestamps.map(ts => new Date(ts * 1000).toTimeString().slice(0, 5)),
    cpu: timestamps.map(ts => cpu.has(ts) ? Math.round(cpu.get(ts)) : null),
    mem: timestamps.map(ts => mem.has(ts) ? Math.round(mem.get(ts)) : null),
  }
}

const renderMiniChart = (points) => {
  nextTick(() => {
    if (!miniEl.value || !drawer.value) return
    if (!miniChart) {
      miniChart = echarts.init(miniEl.value)
      chartObserver = new ResizeObserver(() => miniChart?.resize())
      chartObserver.observe(miniEl.value)
    }
    miniChart.setOption({
      color: ['#2563eb', '#06b6d4'],
      grid: { left: 34, right: 10, top: 24, bottom: 22 },
      tooltip: { trigger: 'axis' },
      legend: { data: ['CPU %', '内存 %'], textStyle: { color: '#64748b' }, top: 0, itemWidth: 14 },
      xAxis: { type: 'category', data: points.labels, ...AX },
      yAxis: { type: 'value', max: 100, ...AX },
      series: [
        { name: 'CPU %', type: 'line', showSymbol: true, symbolSize: 4, data: points.cpu, lineStyle: { color: '#2563eb' }, areaStyle: { color: { type: 'linear', x: 0, y: 0, x2: 0, y2: 1, colorStops: [{ offset: 0, color: 'rgba(37,99,235,.18)' }, { offset: 1, color: 'rgba(37,99,235,0)' }] } } },
        { name: '内存 %', type: 'line', showSymbol: true, symbolSize: 4, data: points.mem, lineStyle: { color: '#06b6d4' } },
      ]
    }, true)
  })
}

let loadVersion = 0
let hostRequestPending = false
const loadHosts = async (silent = false) => {
  silent = silent === true
  const version = ++loadVersion
  hostRequestPending = true
  if (!silent) loading.value = true
  try {
    const result = await fetchHosts({
      keyword: query.value,
      status: statusFilter.value,
      groupId: groupFilter.value,
      page: page.value,
      size: pageSize,
    })
    if (version !== loadVersion) return
    const lastPage = Math.max(1, Math.ceil(result.total / pageSize))
    if (page.value > lastPage) {
      page.value = lastPage
      return loadHosts(silent)
    }
    summary.value = result.summary || { total: result.total }
    updated.value = new Date().toLocaleTimeString('zh-CN', {hour12:false})
    refreshError.value = ''
    hosts.splice(0, hosts.length, ...result.list)
    const current = result.list.find(row => row.agentId === curHost.agentId)
    if (current) {
      Object.assign(curHost, current)
      if (drawer.value) renderTrend()
    }
    else if (drawer.value && curHost.agentId) {
      const agentId = curHost.agentId
      const state = await fetchHostState(agentId)
      if (version === loadVersion && curHost.agentId === agentId) Object.assign(curHost, state)
    }
    total.value = result.total
  } catch (e) {
    if (version === loadVersion) refreshError.value = e?.message || '主机列表加载失败'
  } finally {
    if (version === loadVersion) { loading.value = false; hostRequestPending = false }
  }
}

let queryTimer
watch(query, () => {
  page.value = 1
  clearTimeout(queryTimer)
  queryTimer = setTimeout(loadHosts, 250)
})
watch(statusFilter, () => {
  page.value = 1
  loadHosts()
})
watch(groupFilter, () => {
  page.value = 1
  loadHosts()
})
watch(() => route.query?.keyword, (nextKw) => {
  const normalized = typeof nextKw === 'string' ? nextKw : ''
  if (normalized !== query.value) {
    query.value = normalized
  }
})

const msg = t => ElMessage({ message: t, type: 'success', duration: 1800 })
const busyIsolation = ref('')
const canIsolate = row => row.connectionStatus === 'online' && row.isolationContract === 1 && ['normal', 'isolate_failed'].includes(row.isolationStatus)
const canRestore = row => row.connectionStatus === 'online' && ['isolating', 'isolated', 'isolate_failed', 'restore_failed', 'isolation_unknown'].includes(row.isolationStatus)

// 卸载口令（docs/01 §6.1 防恶意卸载）：平台布防 → 15min 内目标主机执行一次性口令卸载
const armUninstall = async row => {
  try {
    await ElMessageBox.confirm(`将为 ${row.host} 布防一次性卸载口令（15 分钟内有效），确认？`, '卸载 Agent', { type: 'warning' })
  } catch { return }
  try {
    const r = await armUninstallToken(row.agentId)
    ElMessageBox.alert(
      `<p>口令已布防到目标主机，<b>15 分钟内</b>在主机执行：</p>
       <p style="font-family:monospace;background:#0f172a;color:#4ade80;padding:8px;border-radius:4px">${r.usage}</p>
       <p style="color:#94a3b8;font-size:12px">口令一次性消费，过期需重新申请</p>`,
      '卸载口令', { dangerouslyUseHTMLString: true, confirmButtonText: '我已知晓' })
  } catch (e) {
    ElMessage({ message: e?.message || '口令布防失败（主机需在线）', type: 'error' })
  }
}

const resourcesNow = ref(Date.now())
const resourcesFailed = ref(false)
const resourcesPending = ref(false)
let detailVersion = 0

async function refreshResources() {
  resourcesNow.value = Date.now()
  if (!drawer.value || document.visibilityState !== 'visible' || resourcesPending.value) return
  const id = curHost.agentId, version = detailVersion
  if (!id || (!softwareInventory.value.agent_id && !resourcesFailed.value)) return
  resourcesPending.value = true
  try {
    const data = await fetchHostOverview(id)
    if (!drawer.value || version !== detailVersion || id !== curHost.agentId) return
    if (data?.agent_id !== id) throw new Error('主机标识不一致')
    // Collection state stays paired with the last full asset list.
    const inventory = softwareInventory.value
    for (const key of ['agent_id', 'resources', 'hardware', 'policy_version', 'virus_db_version',
      'latest_signature_update', 'agent_resource', 'config_integrity']) inventory[key] = data[key]
    if (Array.isArray(data.samples)) {
      history = data.samples
      renderTrend()
    }
    resourcesFailed.value = false
  } catch {
    if (version === detailVersion) resourcesFailed.value = true
  } finally {
    if (version === detailVersion) resourcesPending.value = false
  }
}
let softwareVersion = 0
const loadSoftwarePage = async (nextPage = softwarePage.value) => {
  if (!curHost.agentId) return
  const agentId = curHost.agentId
  const reqVer = ++softwareVersion
  softwarePage.value = nextPage
  softwareLoading.value = true
  softwareError.value = ''
  try {
    const res = await fetchHostSoftware(agentId, { keyword: softwareKeyword.value, page: nextPage, size: softwareSize })
    if (reqVer !== softwareVersion || curHost.agentId !== agentId) return
    software.value = res.list || []
    if (res.total != null) softwareTotal.value = res.total
  } catch (e) {
    if (reqVer !== softwareVersion) return
    softwareError.value = e?.message || '软件清单加载失败'
  } finally {
    if (reqVer === softwareVersion) softwareLoading.value = false
  }
}
const searchSoftware = () => loadSoftwarePage(1)

const openHost = async (row, anchor = 'overview') => {
  const version = ++detailVersion
  resourcesPending.value = false
  const currentSoftware = ++softwareVersion
  Object.assign(curHost, row)
  curHostGroupId.value = row.groupId ?? null
  containers.value = []
  processes.value = []
  ports.value = []
  disks.value = []
  assetError.value = ''
  failedAssets.value = []
  accounts.value = []
  riskyOnly.value = false
  processFilter.value = ''
  software.value = []
  softwarePage.value = 1
  softwareTotal.value = null
  softwareKeyword.value = ''
  softwareLoading.value = false
  softwareError.value = ''
  softwareInventory.value = {}
  resourcesNow.value = Date.now()
  resourcesFailed.value = false
  protectActions.value = []
  hostIdentity.value = null
  drawer.value = true
  history = []
  external = null
  renderTrend()
  try {
    const data = await fetchHostDetail(row.agentId, { partial:true })
    if (version !== detailVersion || curHost.agentId !== row.agentId) return
    if (data.detail?.agent_id && data.detail.agent_id !== row.agentId) throw new Error('主机标识不一致')
    failedAssets.value = data.failed
    if (data.failed.length) {
      const labels = assetCategories.filter(([key]) => data.failed.includes(key)).map(([, name]) => name)
      assetError.value = labels.join('、') + '读取失败，其他资产仍可查看。请刷新资产重试。'
    }
    containers.value = data.containers || []
    processes.value = data.processes || []
    ports.value = data.ports || []
    disks.value = data.disks || []
    accounts.value = data.accounts || []
    history = data.detail?.samples || []
    renderTrend()
    if (anchor !== 'overview') nextTick(() => jump(anchor))
    if (currentSoftware === softwareVersion) {
      software.value = data.software || []
      softwareTotal.value = data.softwareTotal
      if (data.failed.includes('software')) softwareError.value = '软件读取失败，请重新筛选'
    }
    softwareInventory.value = data.detail || {}
    if (data.detail && 'group_id' in data.detail) {
      curHost.groupId = data.detail.group_id ?? null
      curHost.group = data.detail.group_name || '—'
      curHostGroupId.value = curHost.groupId
    }
    protectActions.value = Array.isArray(data.detail?.recent_protect_actions) ? data.detail.recent_protect_actions : []
  } catch (e) {
    if (version !== detailVersion) return
    resourcesFailed.value = true
    assetError.value = '主机资产加载失败；当前空白不代表主机没有资产'
    ElMessage({ message: e?.message || '主机资产加载失败', type: 'error' })
  }
  if (version === detailVersion) await refreshMetrics(row.agentId, version)
}

async function refreshMetrics(agentId, version) {
  try {
    const metrics = await fetchHostMetrics(agentId)
    if (version === detailVersion && curHost.agentId === agentId) {
      const points = metricPoints(metrics)
      external = points.labels.length && points.cpu.some(Number.isFinite) && points.mem.some(Number.isFinite) ? points : null
      renderTrend()
    }
  } catch (e) {
    if (version === detailVersion) { external = null; renderTrend() }
  }
}

// 隔离 / 解除隔离：CmdProtectAction.ISOLATE_HOST / RESTORE_ISOLATION（本机状态与认证往返确认后生效）
const isolate = async (row, toIsolated) => {
  const tip = toIsolated
    ? '隔离后仅保留 Agent 与平台通信通道，业务访问将被阻断。管理通道失联 10 秒后会自动解除隔离。确认隔离？'
    : '确认解除该主机隔离，恢复业务网络访问？'
  try {
    await ElMessageBox.confirm(tip, toIsolated ? '主机隔离确认' : '解除隔离确认',
      { confirmButtonText: toIsolated ? '确认隔离' : '确认解除', cancelButtonText: '取消', type: 'warning' })
  } catch { return }
  busyIsolation.value = row.agentId
  try {
    const result = await isolateHost(row.agentId, toIsolated)
    row.isolationStatus = result.isolationStatus
    row.isolationError = ''
    row.isolationAutomatic = false
    row.status = result.isolationStatus
    if (curHost.agentId === row.agentId) Object.assign(curHost, row)
    msg(toIsolated ? '隔离指令已下发，等待 Agent 确认' : '解除指令已下发，等待 Agent 确认')
  } catch (e) {
    ElMessage({ message: e?.message || '隔离状态变更失败', type: 'error' })
  } finally {
    busyIsolation.value = ''
  }
}

// 立即采集（CmdCollectNow）
const busyAction = ref('')
const doCollect = async () => {
  busyAction.value = 'collect'
  try {
    const id = curHost.agentId, version = detailVersion
    const previous = new Map((softwareInventory.value.collections || []).map(c => [c.category, c.received_at]))
    await collectNow(id)
    msg('采集指令已下发，正在等待新的资产报告')
    for (let attempt = 0; attempt < 10; attempt++) {
      await new Promise(resolve => setTimeout(resolve, 3000))
      if (!drawer.value || version !== detailVersion) return
      const data = await fetchHostOverview(id).catch(() => null)
      if (!drawer.value || version !== detailVersion) return
      if (data?.collections?.some(c => c.received_at > (previous.get(c.category) || 0))) {
        await openHost(curHost, 'assets')
        return
      }
    }
    ElMessage.info('暂未收到新的资产报告，请稍后刷新资产')
  } catch (e) {
    ElMessage({ message: e?.message || '下发失败', type: 'error' })
  } finally {
    busyAction.value = ''
  }
}

// 在线换证 / 身份吊销 / 恢复注册码
const doRotateCert = async row => {
  try {
    await ElMessageBox.confirm(`确认为 ${row.host} 下发在线换证指令？Agent 将本地生成新密钥并自动重连切换证书。`, '在线换证', { type: 'info' })
  } catch { return }
  busyAction.value = 'rotate'
  try {
    const r = await rotateHostCert(row.agentId, { validMinutes: 60, reason: 'console_manual_rotation' })
    msg(`换证指令已下发（rotationId: ${r.rotationId}）`)
    const idInfo = await fetchHostIdentity(row.agentId)
    if (curHost.agentId === row.agentId) hostIdentity.value = idInfo
  } catch (e) {
    ElMessage({ message: e?.message || '换证下发失败', type: 'error' })
  } finally {
    busyAction.value = ''
  }
}

const doRevokeHost = async row => {
  try {
    await ElMessageBox.confirm(`确认立即吊销 ${row.host} 的身份与证书？活动通道将被踢断且拒绝重连，后续需使用恢复注册码重新接入。`, '吊销主机身份', { type: 'warning' })
  } catch { return }
  busyAction.value = 'revoke'
  try {
    await revokeHostIdentity(row.agentId, { reason: 'console_manual_revoke' })
    msg('主机身份与证书已吊销')
    await loadHosts()
    const idInfo = await fetchHostIdentity(row.agentId)
    if (curHost.agentId === row.agentId) hostIdentity.value = idInfo
  } catch (e) {
    ElMessage({ message: e?.message || '吊销失败', type: 'error' })
  } finally {
    busyAction.value = ''
  }
}

const doRecoveryToken = async row => {
  busyAction.value = 'recovery'
  try {
    const r = await createRecoveryEnrollToken(row.agentId, { validHours: 24, reason: 'console_recovery' })
    const safeUsage = String(r.usage || '').replace(/[<>&"]/g, '')
    ElMessageBox.alert(
      `<p>已为 <b>${String(row.host || '').replace(/[<>&"]/g, '')}</b> 生成单次恢复注册码（<b>${r.validHours}</b> 小时内有效）：</p>
       <p style="font-family:monospace;background:#0f172a;color:#4ade80;padding:8px;border-radius:4px;word-break:break-all">${safeUsage}</p>
       <p style="color:#94a3b8;font-size:12px">请先停止目标主机 Agent 服务后执行上述命令以保留原 agent_id 恢复连接</p>`,
      '恢复注册码', { dangerouslyUseHTMLString: true, confirmButtonText: '我已知晓' })
  } catch (e) {
    ElMessage({ message: e?.message || '生成恢复注册码失败', type: 'error' })
  } finally {
    busyAction.value = ''
  }
}

// 病毒快扫（复用病毒查杀任务通道，QUICK 模式）
const doQuickScan = async () => {
  busyAction.value = 'scan'
  try {
    const id = curHost.agentId, name = curHost.host
    const versions = await fetchVirusVersions()
    if (!hasVirusSignatures(versions?.[0])) return ElMessage.warning('内置特征为空，请在病毒查杀页导入特征或改用其他引擎')
    if (id !== curHost.agentId || !drawer.value) return
    await createVirusTask([id], 1, [], `快扫-${name}`)
    msg('快速扫描任务已下发（结果见病毒查杀页）')
  } catch (e) {
    ElMessage({ message: e?.message || '下发失败', type: 'error' })
  } finally {
    busyAction.value = ''
  }
}

let isolationRefreshTimer, metricsTimer, resourcesTimer
onMounted(async () => {
  window.addEventListener('resize', resizeHost)
  resourcesTimer = setInterval(refreshResources, 10000)
  metricsTimer = setInterval(() => {
    if (drawer.value && document.visibilityState === 'visible') refreshMetrics(curHost.agentId, detailVersion)
  }, 60000)
  isolationRefreshTimer = setInterval(() => {
    if (!hostRequestPending && !busyIsolation.value && document.visibilityState === 'visible') loadHosts(true)
  }, 3000)
  await Promise.all([
    loadHosts(),
    reloadGroups(),
  ])
})
onBeforeUnmount(() => {
  window.removeEventListener('resize', resizeHost)
  disposeChart()
  clearInterval(isolationRefreshTimer)
  clearInterval(metricsTimer)
  clearInterval(resourcesTimer)
  clearTimeout(queryTimer)
  loadVersion++
  detailVersion++
})
</script>

<style scoped>
.profile-tools,.peak-disk { display:flex; gap:8px 16px; align-items:center; flex-wrap:wrap; font-size:13px; }
.profile-tools { margin:0 0 12px; }
.profile-tools .el-button { margin:0; }
.profile-tools span,.peak-disk .warning { color:#a24a12; }
.peak-disk { width:100%; text-align:left; border:1px solid #dce8ed; padding:12px 16px; margin-bottom:14px; border-radius:10px; background:#f6fafb; color:#546c7a; cursor:pointer; overflow-wrap:anywhere; }
.peak-disk strong,.peak-disk b { color:#125e59; }
.peak-disk b:last-child { margin-left:auto; }
.peak-disk:hover { border-color:#188a80; }
.page-actions .el-icon,.filters .el-icon { margin-right:5px; }
.filters .el-input { width:260px; }
.filters .el-select { width:156px; }
.host-action,.plain-link,.asset-links button { cursor:pointer; border:none; background:none; text-align:left; color:#08796e; font:inherit; }
.host-action { font-size:14px; font-weight:650; overflow-wrap:anywhere; }
.subline,.inline-state { color:#637782; font-size:12px; }
.subline { line-height:19px; margin-top:3px; }
.connection { font-weight:550; color:#687c84; }
.connection::before { display:inline-block; content:''; width:7px; height:7px; background:currentColor; border-radius:50%; margin-right:7px; vertical-align:2px; }
.connection.online { color:#078365; }
.connection.pending { color:#b66b12; }
.usage > div { display:grid; align-items:center; grid-template-columns:28px 1fr 44px; gap:5px; font-variant-numeric:tabular-nums; font-size:12px; }
.usage meter { width:100%; height:11px; border:none; }
meter::-webkit-meter-bar { background:#e9eff0; border:0; }
meter::-webkit-meter-optimum-value { background:#139b8d; }
.usage div+div meter::-webkit-meter-optimum-value { background:#537bb8; }
.usage .missing { visibility:hidden; }
.host-attributes :deep(table) { table-layout:fixed; }
.host-attributes :deep(.el-descriptions__content) { overflow-wrap:anywhere; word-break:break-word; }
.host-attributes :deep(.el-select) { max-width:100%; }
.profile { display:grid; grid-template-columns:1.4fr repeat(3,1fr); background:#15383d; border-radius:12px; color:white; padding:22px; gap:16px; align-items:center; }
.profile-id { display:flex; align-items:center; gap:12px; }
.profile-id .el-icon { font-size:26px; color:#52dbc3; }
.profile span,.profile strong { display:block; font-size:12px; color:#c4dfdf; line-height:1.9; overflow-wrap:anywhere; }
.profile strong { font-size:16px; color:white; }
.snapshot-time,.host-graph h4 span { font-weight:400; font-size:12px; color:#637782; }
.snapshot-time { margin-top:8px; }
.asset-links { position:sticky; top:-1px; z-index:5; background:white; margin:10px 0; display:flex; gap:18px; overflow:auto; border-bottom:1px solid #e6ecee; }
.asset-links button { flex-shrink:0; font-weight:550; padding:13px 0; border-bottom:2px solid transparent; }
.asset-links button:hover { border-color:#087f76; }
.asset-links button span { color:#647780; font-size:12px; }
[data-block] { scroll-margin-top:60px; }
.container-assets,.host-graph { margin-top:16px; border:1px solid #e2e9eb; border-radius:10px; padding:16px; min-width:0; overflow-wrap:anywhere; }
[data-block] h4 { display:flex; justify-content:space-between; align-items:center; margin-bottom:10px; color:#223941; font-size:15px; flex-wrap:wrap; }
.host-graph { margin-bottom:14px; }
@media(max-width:740px) {
  .filters .el-input { width:100%; }
  .filters .el-select { width:calc(50% - 5px); }
  .profile { grid-template-columns:repeat(2,1fr); padding:14px; }
  .profile strong { font-size:14px; }
  .profile-id .el-icon { display:none; }
  .container-assets,.host-graph { padding:10px; }
  .inventory :deep(.el-pagination) { overflow:auto; }
}
</style>
