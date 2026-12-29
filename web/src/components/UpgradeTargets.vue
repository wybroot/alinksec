<template>
  <el-dialog v-model="show" append-to-body width="min(850px, 96vw)" top="6vh" title="灰度下发升级"
    :close-on-click-modal="false" :close-on-press-escape="!saving" :show-close="!saving" @closed="emit('close')">
    <div class="target"><strong>{{ pkg.version }}</strong> {{ pkg.platform }} <span>将重启 Agent，建议先选择少量在线主机验证。</span></div>
    <template v-if="!review">
      <div class="filters">
        <el-input v-model="keyword" :disabled="checking" clearable placeholder="搜索主机名 / IP / ID" />
        <el-select v-model="groupId" :disabled="checking" placeholder="全部分组" clearable filterable>
          <el-option label="未分组" :value="0" />
          <el-option v-for="g in groups" :key="g.id" :label="g.name" :value="g.id" />
        </el-select>
        <el-checkbox v-model="online" :disabled="checking">仅在线</el-checkbox>
        <el-button link type="primary" :disabled="checking" @click="load">刷新</el-button>
        <el-button link type="primary" :disabled="checking" @click="togglePaste">{{ paste ? '取消粘贴' : '粘贴 Agent ID' }}</el-button>
      </div>
      <div v-if="paste" class="paste">
        <el-input v-model="manualText" type="textarea" :rows="2" :disabled="checking" placeholder="完整 Agent ID，用逗号或换行分隔" @input="pasteError=''" />
        <div class="bottom">
          <span class="muted">每次最多 {{ size }} 台，按当前分组和在线条件核对，重复 ID 自动合并。</span>
          <el-button size="small" :loading="checking" :disabled="loading || !manualIds.length || manualIds.length > size" @click="addManual">核验并添加（{{ manualIds.length }} 台）</el-button>
        </div>
        <el-alert v-if="pasteError" type="error" :title="pasteError" :closable="false" />
      </div>
      <el-alert v-if="groupError" :closable="false" type="warning" title="分组加载失败，仍可按主机搜索" />
      <el-alert v-if="error" :closable="false" type="error" :title="error" />
    </template>
    <el-alert v-else :closable="false" type="warning" :title="'确认更新以下 ' + chosen.length + ' 台主机？离线主机将在重新连接后尝试执行。'" />
    <el-table v-loading="loading || checking" :data="review ? chosen : rows" max-height="42vh" stripe size="small" empty-text="未找到匹配的主机">
      <el-table-column v-if="!review" width="46" align="center">
        <template #header>
          <el-checkbox aria-label="选择本页可升级主机" :disabled="!eligible.length" :model-value="!!eligible.length && eligible.every(h => selected.has(h.agentId))"
            :indeterminate="someSelected" @change="toggle(eligible,$event)" />
        </template>
        <template #default="{row}">
          <el-checkbox :aria-label="'选择升级 ' + row.host" :model-value="selected.has(row.agentId)"
            :disabled="!!blocker(row) && !selected.has(row.agentId)" @change="toggle([row],$event)" />
        </template>
      </el-table-column>
      <el-table-column label="主机 / 地址 / Agent ID" min-width="165" show-overflow-tooltip>
        <template #default="{row}">{{ row.host || '—' }}<div class="muted">{{ row.ip }}</div><div class="agent-id">{{ row.agentId }}</div></template>
      </el-table-column>
      <el-table-column label="所属分组" min-width="110" show-overflow-tooltip>
        <template #default="{row}">{{ row.groupId == null ? '未分组' : row.group }}</template>
      </el-table-column>
      <el-table-column label="平台 / 当前版本" min-width="145" show-overflow-tooltip>
        <template #default="{row}">{{ hostPlatform(row) || row.arch }}<div class="muted">{{ row.ver }}</div></template>
      </el-table-column>
      <el-table-column label="升级条件" min-width="156">
        <template #default="{row}"><span :class="blocker(row) ? 'muted' : row.connectionStatus === 'online' ? 'ok' : 'offline'">
          {{ blocker(row) || (row.connectionStatus === 'online' ? '在线 · 可升级' : '离线 · 重连后派发') }}
        </span></template>
      </el-table-column>
      <el-table-column v-if="review" width="65"><template #default="{row}">
        <el-button link type="primary" :disabled="saving" @click="toggle([row],false)">移除</el-button>
      </template></el-table-column>
    </el-table>
    <div class="bottom">
      <span>已选 {{ chosen.length }} 台 · 离线 {{ offline }} 台</span>
      <el-button link :disabled="saving || checking || !chosen.length" @click="selected.clear(); review=false">清空选择</el-button>
      <el-pagination v-if="!review" :disabled="checking" small layout="prev,pager,next" :pager-count="5" :total="total" :page-size="size"
        v-model:current-page="page" @current-change="load" />
    </div>
    <template #footer>
      <el-button :disabled="saving" @click="back">{{ review ? '返回选择' : '取消' }}</el-button>
      <el-button type="primary" :loading="saving" :disabled="loading || checking || manualIds.length > 0 || !chosen.length" @click="nextStep">
        {{ review ? '确认下发' : '核对目标' }}（{{ chosen.length }} 台）
      </el-button>
    </template>
  </el-dialog>
</template>

<script setup>
import { computed, ref, watch, onBeforeUnmount, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { fetchHosts, fetchGroups, dispatchUpgrade } from '../api'
import { upgradeBlocker, hostPlatform, formatUpgradeDispatchMessage, parseDispatchIds, resolveDispatchHosts, sortDispatchHosts } from '../utils/upgradeBatches'

const props = defineProps({ pkg: { type: Object, required: true } })
const emit = defineEmits(['close', 'created'])
const show = ref(true), review = ref(false), loading = ref(false), saving = ref(false)
const keyword = ref(''), online = ref(true), groupId = ref(null), groups = ref([])
const error = ref(''), groupError = ref(false), total = ref(0), page = ref(1), size = 20
const rows = ref([]), selected = ref(new Map())
const blocker = host => upgradeBlocker(host, props.pkg)
const eligible = computed(() => rows.value.filter(h => !blocker(h)))
const chosen = computed(() => [...selected.value.values()])
const offline = computed(() => chosen.value.filter(h => h.connectionStatus !== 'online').length)
const someSelected = computed(() => eligible.value.some(h => selected.value.has(h.agentId)) && eligible.value.some(h => !selected.value.has(h.agentId)))
const paste = ref(false), checking = ref(false), manualText = ref(''), pasteError = ref('')
const manualIds = computed(() => parseDispatchIds(manualText.value))
let seq=0, timer

function togglePaste() {
  paste.value = !paste.value
  manualText.value = ''
  pasteError.value = ''
}

function scope() {
  return { groupId: groupId.value, status: online.value ? 'online' : '', size }
}

async function addManual() {
  const ids = manualIds.value
  if (checking.value || loading.value || !ids.length || ids.length > size) return
  checking.value = true
  pasteError.value = ''
  try {
    const hosts = await resolveDispatchHosts(ids, props.pkg, keyword => {
      if (!show.value) throw new Error('已取消')
      return fetchHosts({ ...scope(), keyword, page: 1 })
    })
    if (!show.value) return
    toggle(hosts, true)
    togglePaste()
  } catch (e) {
    pasteError.value = e.message || '主机核验失败，本次未添加'
  } finally {
    checking.value = false
  }
}

function toggle(hosts, checked) {
  for (const host of hosts) {
    if (checked && !blocker(host)) selected.value.set(host.agentId, host)
    else selected.value.delete(host.agentId)
  }
  if (!selected.value.size) review.value = false
}
async function load() {
  clearTimeout(timer)
  const request = ++seq
  loading.value = true
  error.value = ''
  try {
    const result = await fetchHosts({ ...scope(), keyword: keyword.value, page: page.value })
    if (request !== seq) return
    total.value = result.total
    rows.value = sortDispatchHosts(result.list, props.pkg)
    for (const host of rows.value) {
      if (selected.value.has(host.agentId)) toggle([host], !blocker(host))
    }
  } catch (e) {
    if (request === seq) { rows.value = []; error.value = e.message || '主机读取失败' }
  } finally { if (request === seq) loading.value = false }
}
watch([keyword, groupId, online], () => {
  ++seq
  clearTimeout(timer)
  loading.value = true
  page.value = 1
  timer = setTimeout(load, 250)
})
onMounted(() => {
  fetchGroups().then(data => { groups.value = data }).catch(() => { groupError.value = true })
  load()
})
onBeforeUnmount(() => { clearTimeout(timer); ++seq })
function back() {
  if (review.value) review.value = false
  else show.value = false
}
function nextStep() {
  if (review.value) return submit()
  if (paste.value) togglePaste()
  review.value = true
}
async function submit() {
  if (!review.value || saving.value || !chosen.value.length) return
  saving.value = true
  try {
    const result = await dispatchUpgrade(props.pkg.id, [...selected.value.keys()])
    ElMessage.success(formatUpgradeDispatchMessage(result, selected.value.size))
    show.value = false
    emit('created', result.batchId)
  } catch (e) {
    ElMessage.error(e.message || '下发失败，请核对升级批次')
  } finally { saving.value = false }
}
</script>

<style scoped>
.filters,.bottom,.target { display:flex; flex-wrap:wrap; align-items:center; gap:10px; margin:12px 0; }
.target { padding:14px; color:#164e50; background:#ecf7f6; border-radius:8px; }
.target span { margin-left:auto; font-size:12px; }
.bottom .el-pagination { margin-left:auto; }
.filters .el-input { width:230px; }
.filters .el-select { width:180px; }
.agent-id { font:12px ui-monospace, monospace; overflow-wrap:anywhere; }
.paste { padding:10px; margin-bottom:10px; background:#f4f8fa; font-size:12px; overflow-wrap:anywhere; }
.muted { color:#677e87; }
.ok { color:#06786d; }
.offline { color:#915707; }
</style>
