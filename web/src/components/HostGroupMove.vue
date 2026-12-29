<template>
  <el-dialog v-model="visible" :title="title" width="min(760px, 96vw)" top="8vh" append-to-body
    :show-close="!saving" :close-on-press-escape="!saving" :close-on-click-modal="false" @closed="emit('close')">
    <div v-if="batch" class="line">
      <span>目标分组</span>
      <el-select v-model="target" filterable placeholder="请选择目标分组" style="width:240px" :disabled="saving">
        <el-option label="未分组（移出原组）" :value="0" />
        <el-option v-for="g in groups" :key="g.id" :label="g.name" :value="g.id" />
      </el-select>
    </div>
    <div v-else class="line">
      <el-input v-model="keyword" placeholder="主机名 / IP 搜索" clearable style="width:240px" />
      <el-checkbox v-if="adding" v-model="ungrouped">只看未分组</el-checkbox>
      <el-button link type="primary" :disabled="!selection.length" @click="selection = []">清空选择</el-button>
    </div>
    <el-table v-loading="loading" :data="rows" stripe max-height="44vh" empty-text="暂无符合条件的主机">
      <HostSelectionColumn v-if="!batch" v-model="selection" :rows="rows" :exclude-group="adding ? group.id : undefined" />
      <el-table-column label="主机" min-width="160" show-overflow-tooltip>
        <template #default="{ row }">{{ row.host || row.agentId }}</template>
      </el-table-column>
      <el-table-column prop="ip" label="IP" min-width="130" show-overflow-tooltip />
      <el-table-column label="当前分组" min-width="135" show-overflow-tooltip>
        <template #default="{ row }">{{ row.groupId == null ? '未分组' : row.group }}
          <span v-if="adding && row.groupId === group.id">（已在组内）</span>
        </template>
      </el-table-column>
    </el-table>
    <div class="line bottom">
      已选 {{ selection.length }} 台
      <el-pagination v-if="!batch" small layout="total, prev, pager, next" :pager-count="5"
        :total="total" :page-size="size" v-model:current-page="page" @current-change="load" />
    </div>
    <p v-if="selection.length">原归属　{{ origins }}</p>
    <p>{{ removing ? '移出后主机将变为未分组，仍由平台管理。' : '每台主机只属于一个分组，跨组移动会从原组移出。' }}</p>
    <template #footer>
      <el-button :disabled="saving" @click="visible = false">取消</el-button>
      <el-button type="primary" :loading="saving" :disabled="loading || !changes.length" @click="save">
        {{ adding ? '确认添加' : removing ? '确认移出' : '确认调整' }}（{{ changes.length }} 台）
      </el-button>
    </template>
  </el-dialog>
</template>

<script setup>
import { computed, ref, watch, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { fetchHosts, moveGroupMembers } from '../api'
import HostSelectionColumn from './HostSelectionColumn.vue'

const props = defineProps({ mode: String, group: Object, groups: Array, initial: Array })
const emit = defineEmits(['close', 'refresh'])
const batch = props.mode === 'batch', adding = props.mode === 'add', removing = props.mode === 'remove'
const title = batch ? '批量分组' : (adding ? '添加主机' : '管理成员') + ' · ' + props.group.name
const visible = ref(true), saving = ref(false), loading = ref(false)
const selection = ref(batch ? props.initial : [])
const rows = ref(batch ? props.initial : [])
const target = ref(batch ? undefined : adding ? props.group.id : 0)
const keyword = ref(''), ungrouped = ref(false), page = ref(1), total = ref(0), size = 20
const changes = computed(() => target.value == null ? [] : selection.value.filter(row => (row.groupId ?? 0) !== target.value))
const origins = computed(() => {
  const counts = new Map()
  for (const row of selection.value) {
    const label = row.groupId == null ? '未分组' : '「' + row.group + '」'
    counts.set(label, (counts.get(label) || 0) + 1)
  }
  return [...counts].map(([name, n]) => name + ' ' + n + ' 台').join('、')
})

let request = 0, timer
async function load() {
  const version = ++request
  loading.value = true
  try {
    const result = await fetchHosts({ keyword: keyword.value, groupId: removing ? props.group.id : ungrouped.value ? 0 : null, page: page.value, size })
    if (version !== request) return
    rows.value = result.list
    total.value = result.total
  } catch (e) {
    if (version === request) { rows.value = []; total.value = 0; ElMessage.error(e.message) }
  } finally {
    if (version === request) loading.value = false
  }
}
if (!batch) load()
watch([keyword, ungrouped], () => {
  request++
  loading.value = true
  page.value = 1
  clearTimeout(timer)
  timer = setTimeout(load, 250)
})
onBeforeUnmount(() => { request++; clearTimeout(timer) })

async function save() {
  if (saving.value || !changes.value.length) return
  saving.value = true
  try {
    const n = await moveGroupMembers(target.value || null, changes.value)
    ElMessage.success('已更新 ' + n + ' 台主机的分组')
  } catch (e) {
    ElMessage.error(e.message || '调整分组失败，请刷新后重试')
  } finally {
    saving.value = false
    visible.value = false
    emit('refresh')
  }
}
</script>

<style scoped>
.line { display:flex; align-items:center; gap:12px; flex-wrap:wrap; margin-bottom:14px; }
.bottom { margin-top:12px; justify-content:space-between; }
p { font-size:13px; color:#64748b; line-height:1.8; overflow-wrap:anywhere; max-height:10vh; overflow:auto; }
</style>
