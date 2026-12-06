<template>
  <section class="ops-health-panel" aria-label="平台健康">
    <div class="ops-toolbar">
      <div>
        <h3>平台运维健康与自监控</h3>
        <p class="hint">实时核查数据库、磁盘容量、队列积压、审计落库、引擎就绪与备份状态；平台失联依赖宿主机独立看门狗从外部告警。</p>
      </div>
      <div class="ops-actions">
        <el-button :loading="loading" :disabled="checking" @click="refresh">刷新状态</el-button>
        <el-button type="primary" :loading="checking" :disabled="loading" @click="runCheckNow">立即巡检并更新告警</el-button>
      </div>
    </div>

    <el-alert v-if="error" :title="error" type="error" :closable="false" role="alert" style="margin-bottom:12px" />
    <p v-if="loading && !data" role="status">正在采集平台健康指标…</p>

    <template v-if="data">
      <el-alert
        :title="overallTitle(data.overall)"
        :description="`最近巡检：${fmtTime(data.checkedAt)} · 运行模式：${data.mode === 'cluster' ? '多副本集群' : '单实例'}`"
        :type="overallAlertType(data.overall)"
        :closable="false"
        show-icon
        style="margin-bottom:12px"
      />
      <el-alert
        v-if="data.externalWatchdogRequired"
        type="info"
        :closable="false"
        title="独立外部发现边界"
        description="当平台进程退出、端口不可达或数据库完全宕机时，应用内部无法发送告警；请在宿主机部署并启用 deploy/health_watchdog.py（systemd: alinksec-watchdog.timer）以独立通道外发故障/恢复通知与死人开关心跳。"
        style="margin-bottom:16px"
      />

      <el-table :data="rows" stripe size="small" empty-text="暂无检查项">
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
    </template>
  </section>
</template>

<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { fetchOpsHealth, triggerOpsHealthCheck } from '../api'

const data = ref(null)
const loading = ref(false)
const checking = ref(false)
const error = ref('')
let alive = true

const rows = computed(() => {
  const checks = data.value?.checks || {}
  return ['database', 'disk', 'queue', 'audit', 'engines', 'backup']
    .map(key => checks[key])
    .filter(Boolean)
})

const overallTitle = status => ({
  ok: '平台运维健康正常',
  degraded: '平台存在降级项（已触发或待触发中危告警）',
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

async function refresh() {
  loading.value = true
  error.value = ''
  try {
    const res = await fetchOpsHealth()
    if (alive) data.value = res
  } catch (e) {
    if (alive) error.value = e?.message || '读取平台健康状态失败'
  } finally {
    if (alive) loading.value = false
  }
}

async function runCheckNow() {
  checking.value = true
  error.value = ''
  try {
    const res = await triggerOpsHealthCheck()
    if (alive) {
      data.value = res
      ElMessage.success('已完成巡检并同步告警状态')
    }
  } catch (e) {
    if (alive) error.value = e?.message || '触发巡检失败'
  } finally {
    if (alive) checking.value = false
  }
}

onMounted(refresh)
onBeforeUnmount(() => { alive = false })
</script>

<style scoped>
.ops-health-panel { min-width: 0; }
.ops-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 16px; margin-bottom: 14px; flex-wrap: wrap; }
.ops-actions { display: flex; gap: 8px; flex-wrap: wrap; }
h3 { margin: 0 0 4px; }
.hint { margin: 0; color: #94a3b8; font-size: 12px; }
</style>
