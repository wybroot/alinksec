<template>
  <el-dialog v-model="visible" title="特征库同步明细" width="min(940px, calc(100vw - 24px))" top="5vh" destroy-on-close>
    <p class="note">以在线主机最近上报的内置库版本为准。更新指令完成后，仍需等心跳确认。非在线主机单独列出。</p>
    <div class="tools">
      <el-select v-model="state" aria-label="同步状态" style="width:165px" @change="search">
        <el-option v-for="(label, key) in labels" :key="key" :value="key" :label="label" />
      </el-select>
      <el-input v-model.trim="term" placeholder="主机名、IP 或 Agent ID" maxlength="128" clearable @keyup.enter="search" @clear="search" />
      <el-button type="primary" @click="search">查询</el-button>
      <el-button :loading="loading" @click="load(page)">刷新明细</el-button>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false">
      <el-button link type="primary" @click="load(page)">重试</el-button>
    </el-alert>
    <div v-else-if="data">
      <div class="target">
        <span>目标版本 <b>{{ data.version || '未发布' }}</b></span>
        <span>{{ labels[state] }} · {{ data.total }} 台</span>
      </div>
      <el-alert v-if="!data.usable" title="服务端暂无有效特征，在线主机无法确认同步。" type="warning" :closable="false" />
      <el-alert v-else-if="data.version !== version" title="概况与明细版本不同，请刷新概况后再核对。" type="warning" :closable="false" />
      <section class="hosts">
        <article v-for="row in data.list" :key="row.agent_id">
          <div><strong>{{ row.hostname || row.agent_id }}</strong><small>{{ row.ip || '未报 IP' }} · {{ row.agent_id }}</small></div>
          <div>
            <strong class="state" :class="row.sync_state">{{ labels[row.sync_state] }}</strong>
            <small>上报版本 {{ row.virus_db_version || '—' }}</small>
          </div>
          <div>最近指令 · {{ receipt(row) }}<small>心跳 {{ time(row.last_heartbeat) }}</small></div>
          <el-button link type="primary" @click="locate(row)">定位主机</el-button>
        </article>
      </section>
      <el-empty v-if="!data.list.length" :image-size="62" :description="data.total ? '本页已无记录，请返回上一页' : '没有符合当前条件的主机'" />
      <el-pagination v-if="data.total > size || page > 1" small layout="prev, pager, next" :pager-count="5"
                     :current-page="page" :page-size="size" :total="data.total" @current-change="load" />
    </div>
    <p v-else-if="loading" class="note">正在核对主机版本…</p>
  </el-dialog>
</template>

<script setup>
import { ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { fetchSignatureHosts } from '../api'
import { formatSignatureUpdateStatus } from '../utils/hostOperations'
import { parseTimestamp } from '../utils/hostTelemetry'

const visible = defineModel()
defineProps({ version: String })
const router = useRouter()
const labels = { attention: '在线待核对', different: '版本不一致', missing: '未报版本', unavailable: '无有效特征', synced: '已同步', offline: '非在线', all: '全部主机' }
const state = ref('attention'), term = ref(''), page = ref(1)
const data = ref(null), loading = ref(false), error = ref('')
const size = 20
let serial = 0, keyword = ''
const time = value => parseTimestamp(value)?.toLocaleString('zh-CN', { hour12: false }) || '—'
const receipt = row => formatSignatureUpdateStatus(row.update_status == null ? null : {
  status: row.update_status, message: row.update_busy === 1 ? '当时已有更新在执行' : '',
  created_at: row.update_created_at, finished_at: row.update_finished_at,
})
function locate(row) {
  visible.value = false
  router.push({ path: '/hosts', query: { keyword: row.agent_id } })
}
function search() {
  keyword = term.value
  load(1)
}
async function load(next) {
  if (!visible.value) return
  const request = ++serial
  page.value = next
  data.value = null
  error.value = ''
  loading.value = true
  try {
    const result = await fetchSignatureHosts(state.value, keyword, next, size)
    if (request === serial) data.value = result
  } catch (e) {
    if (request === serial) error.value = e.message || '读取同步明细失败'
  } finally {
    if (request === serial) loading.value = false
  }
}
watch(visible, open => {
  if (!open) { ++serial; return }
  state.value = 'attention'
  term.value = ''
  search()
})
</script>

<style scoped>
.note,small { color:#607387; font-size:12px; line-height:1.65; }
.tools,.target { display:flex; flex-wrap:wrap; align-items:center; gap:10px; margin:16px 0; }
.tools .el-input { flex:1; min-width:210px; }
.tools .el-button { margin:0; }
.target { justify-content:space-between; background:#eff7f6; padding:12px; border-radius:8px; color:#245d58; overflow-wrap:anywhere; }
.state { color:#934209; background:#fff3df; border-radius:4px; padding:3px 6px; font-size:12px; }
.state.synced { color:#116050; background:#e4f6ef; }
.state.offline { color:#425569; background:#ecf0f5; }
.hosts { max-height:48vh; overflow:auto; }
article { display:grid; grid-template-columns:1.3fr 1fr 1.4fr auto; align-items:center; gap:12px; border-bottom:1px solid #e2e8f0; padding:15px 6px; font-size:13px; overflow-wrap:anywhere; }
small { display:block; margin-top:5px; }
.el-pagination { margin-top:14px; justify-content:flex-end; }
@media (max-width:700px) { article { grid-template-columns:1fr auto; } article > div:first-child, article > div:nth-child(3) { grid-column:1/-1; } article > div:nth-child(2) { grid-column:1; grid-row:2; } article .el-button { grid-column:2; grid-row:2; } }
</style>
