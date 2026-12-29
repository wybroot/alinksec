<template>
  <el-button @click="manage">注册码管理</el-button>
  <el-button type="primary" @click="install()">+ 安装 Agent</el-button>

  <el-dialog v-model="managing" title="注册码管理" width="min(1180px, 96vw)" top="7vh"
    destroy-on-close append-to-body @close="hideSecret">
    <div class="line">
      <el-radio-group v-model="availableOnly" @change="refresh">
        <el-radio-button :value="true">可用注册码</el-radio-button>
        <el-radio-button :value="false">全部记录</el-radio-button>
      </el-radio-group>
      <span style="flex:1">可复用码的同一条安装命令可用于多台主机。</span>
      <el-button :loading="loading" @click="refresh">刷新</el-button>
      <el-button type="primary" :disabled="busy" @click="newBatch">新建注册码</el-button>
    </div>
    <div v-if="revealed" class="line revealed">
      <b>#{{ revealed.id }}</b>
      <code ref="revealedText">{{ revealed.token }}</code>
      <el-button @click="hideSecret">隐藏</el-button>
      <p>30 秒后自动隐藏，请勿分享给无关人员。</p>
    </div>
    <el-table style="margin-top:12px" v-loading="loading" :data="codes" max-height="55vh" empty-text="暂无注册码">
      <el-table-column label="名称 / 注册码" min-width="195">
        <template #default="{row}">
          <b>#{{ row.id }} {{ row.note || (row.target_agent_id ? '恢复码' : '未命名') }}</b>
          <p class="mono">{{ row.tokenPrefix }}</p>
          <p v-if="!row.target_agent_id">注册分组　{{ row.group_name || '未分组' }}</p>
          <p v-if="row.target_agent_id">仅恢复 {{ row.target_agent_id }}</p>
        </template>
      </el-table-column>
      <el-table-column label="类型" width="96">
        <template #default="{row}">
          <el-tag :type="row.target_agent_id ? 'info' : row.max_uses > 1 ? 'primary' : 'warning'" effect="plain">
            {{ row.target_agent_id ? '恢复码' : row.max_uses > 1 ? '可复用' : '一次性' }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="状态" width="90">
        <template #default="{row}">
          <el-tag :type="state[row.state]?.[1] || 'info'">{{ state[row.state]?.[0] || '未知' }}</el-tag>
        </template>
      </el-table-column>
      <el-table-column label="使用次数" width="146">
        <template #default="{row}">剩余 {{ remaining(row) }} 次
          <p>已用 {{ row.used_count }} / 共 {{ row.max_uses }} 次</p>
        </template>
      </el-table-column>
      <el-table-column label="创建人 / 到期时间" width="190">
        <template #default="{row}">{{ row.creator || (row.created_by ? '#' + row.created_by : '系统初始化') }}
          <p>{{ date(row.expireAt) }}</p></template>
      </el-table-column>
      <el-table-column v-if="!availableOnly" label="吊销人 / 时间" min-width="160">
        <template #default="{row}">{{ row.revoker || (row.revoked_by ? '#' + row.revoked_by : '—') }}
          <p v-if="row.revoked_at">{{ date(row.revoked_at) }}</p></template>
      </el-table-column>
      <el-table-column label="操作" width="350">
        <template #default="{row}">
          <template v-if="row.state === 'active' && !row.target_agent_id">
            <el-button link type="primary" :disabled="busy" @click="install(row)">{{ row.max_uses > 1 ? '批量安装' : '单机安装' }}</el-button>
            <el-button link type="primary" :disabled="busy" @click="reveal(row, false)">查看</el-button>
            <el-button link type="primary" :disabled="busy" @click="reveal(row, true)">复制注册码</el-button>
          </template>
          <el-button link type="primary" @click="showHosts(row)">关联主机 ({{ row.used_count }})</el-button>
          <el-button v-if="row.state !== 'revoked'" link type="danger" :disabled="busy" @click="revoke(row)">吊销</el-button>
        </template>
      </el-table-column>
    </el-table>
    <div class="line foot">
      <p>创建、查看、签发命令与吊销记录可在「操作审计」中按注册码编号核对。</p>
      <el-button v-if="more" :loading="loading" @click="loadCodes(availableOnly, true)">加载更多</el-button>
    </div>
  </el-dialog>

  <el-dialog v-model="details" :title="'关联主机 · #' + current?.id" width="min(820px, 96vw)"
    append-to-body destroy-on-close @close="current = null">
    <p>已使用 {{ current?.used_count }} 次。仅显示保存了注册关联的记录，较早的注册可能没有明细。</p>
    <el-table v-loading="hostLoading" :data="hosts" max-height="50vh">
      <el-table-column label="主机" min-width="240">
        <template #default="{row}">{{ row.hostname || '未找到主机' }} {{ row.deleted ? '（已删除）' : '' }}
          <p class="mono">{{ row.agent_id }}</p></template>
      </el-table-column>
      <el-table-column prop="ip" label="IP" min-width="135" />
      <el-table-column label="注册时间" min-width="165">
        <template #default="{row}">{{ date(row.created_at_ms) }}</template>
      </el-table-column>
    </el-table>
    <div class="line foot">
      <el-button :disabled="hostLoading || page === 1" @click="loadHosts(page - 1)">上一页</el-button>
      <span>第 {{ page }} 页</span>
      <el-button :disabled="hostLoading || hosts.length < 20 || page * 20 >= current?.used_count" @click="loadHosts(page + 1)">下一页</el-button>
    </div>
  </el-dialog>

  <el-dialog v-model="creating" title="新建注册码" width="min(530px, 94vw)" append-to-body
    destroy-on-close :close-on-click-modal="false" :close-on-press-escape="!busy" :show-close="!busy">
    <el-form label-width="88px">
      <el-form-item label="名称">
        <el-input v-model="name" maxlength="80" placeholder="选填，如华东机房" :disabled="busy" />
      </el-form-item>
      <el-form-item label="注册分组">
        <el-select v-model="groupId" clearable filterable placeholder="未分组" :disabled="busy">
          <el-option v-for="g in groups" :key="g.id" :label="g.name" :value="g.id" />
        </el-select>
        <p>新主机首次注册时自动入组，后续可手动调整。</p>
      </el-form-item>
      <el-form-item label="使用方式">
        <el-radio-group v-model="mode" :disabled="busy">
          <el-radio value="single">一次性</el-radio>
          <el-radio value="batch">可复用</el-radio>
        </el-radio-group>
      </el-form-item>
      <el-form-item v-if="mode === 'batch'" label="总次数">
        <el-input-number v-model="uses" :disabled="busy" :min="2" :max="10000" :precision="0" controls-position="right" />
      </el-form-item>
      <el-form-item label="有效天数">
        <el-input-number v-model="days" :disabled="busy" :min="1" :max="365" :precision="0" controls-position="right" />
      </el-form-item>
    </el-form>
    <p>{{ mode === 'batch' ? '同一条命令可重复执行，每成功注册一台主机扣一次。' : '仅允许注册一台主机，成功后即用尽。' }}到期或吊销后停止接受新注册。</p>
    <template #footer>
      <el-button :disabled="busy" @click="creating = false">取消</el-button>
      <el-button type="primary" :loading="busy" :disabled="!days || (mode === 'batch' && !uses)" @click="create">创建注册码</el-button>
    </template>
  </el-dialog>

  <el-dialog v-model="installing" :title="selected ? (batchMode ? '批量安装' : '单机安装') + ' · #' + selected.id : '安装 Agent'" width="min(760px, 96vw)" top="5vh" append-to-body
    destroy-on-close :close-on-click-modal="false" :close-on-press-escape="!busy"
    :show-close="!busy" @close="clearInstall">
    <div class="wizard">
      <div v-if="selected" class="summary">
        <b>{{ selected.note || '未命名' }} · {{ batchMode ? '可复用' : '一次性' }}</b>
        <p>注册分组　{{ selected.group_name || '未分组' }}（沿用注册码设置）</p>
        <p>剩余 {{ ticket?.remaining ?? remaining(selected) }} 次，共 {{ selected.max_uses }} 次，{{ date(selected.expireAt) }} 到期</p>
        <p>{{ batchMode ? '同一条命令可在多台同系统、同架构的主机执行。所有命令与注册码共享额度。' : '使用此注册码只能注册一台主机。' }}次数用尽、过期或吊销后失效。</p>
      </div>
      <div v-else class="summary">
        <b>临时单机安装 · 一次性</b>
        <div class="line">注册分组
          <el-select v-model="groupId" clearable filterable placeholder="未分组" :disabled="busy || !!ticket" style="width:240px">
            <el-option v-for="g in groups" :key="g.id" :label="g.name" :value="g.id" />
          </el-select>
        </div>
        <p>生成后 10 分钟内有效，只能注册一台主机。需要复用命令或使用已有注册码时，请前往「注册码管理」。</p>
        <el-button link type="primary" :disabled="busy" @click="openManager">前往注册码管理</el-button>
      </div>
      <h4>1　选择目标系统</h4>
      <div class="line">
        <el-radio-group v-model="target">
          <el-radio-button v-for="(text, key) in platforms" :key="key" :value="key">{{ text }}</el-radio-button>
        </el-radio-group>
        <span v-if="pkg" class="mono">{{ manifest.server }}</span>
      </div>
      <div v-if="pkg" class="line">
        <a :href="pkg.url" download>下载安装包（{{ pkg.size }} MB）</a>
        <a href="/agent-install/alinksec-ca.crt" download>下载公开 CA</a>
        <details><summary>SHA-256</summary><p class="mono">{{ pkg.sha256 }}</p></details>
      </div>
      <p v-else-if="preparing">正在读取安装包清单…</p>
      <el-alert v-else type="warning" :closable="false" title="安装包暂不可用。请确认已通过 HTTPS 访问，并按照部署文档第 8 节准备安装包。" />

      <h4>2　复制命令到目标主机执行</h4>
      <template v-if="pkg">
        <p>{{ target === 'windows-amd64' ? '使用管理员 PowerShell（需 curl.exe，并允许本地脚本运行）' : '使用 root 的 Bash 终端（需 curl、sha256sum 和 tar）' }}。无需手动输入注册码。无 systemd 时请按提示前台运行。</p>
        <div class="line">
          <el-button v-if="!ticket" type="primary" :loading="busy" @click="generate">{{ batchMode ? '生成批量安装命令' : '生成一次性安装命令' }}</el-button>
          <el-button v-if="pkg.command" type="primary" @click="copy(commandText)">复制安装命令</el-button>
          <p v-if="ticket">#{{ ticket.id }} · {{ batchMode ? '可复用' : '一次性' }} · {{ date(ticket.expireAt) }} 到期</p>
        </div>
        <pre v-if="pkg.command" ref="commandText">{{ pkg.command }}</pre>
        <p v-if="ticket" class="notice">命令含安装凭证，请仅分发给授权主机，并注意清理终端历史。如有泄露，请在注册码管理中吊销 #{{ ticket.id }}。</p>
        <p v-else>生成命令不扣次数，成功注册后才扣一次。</p>
      </template>
    </div>
  </el-dialog>
</template>

<script setup>
import { ref, computed, onBeforeUnmount, nextTick } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { quickInstall, createInstallTicket, revealEnrollToken, createEnrollToken, fetchEnrollTokens, revokeEnrollToken, fetchEnrolledHosts } from '../api'
import { platforms, installPackage } from '../utils/agentInstaller'

defineProps({ groups: Array })
const emit = defineEmits(['refresh-groups'])
const groupId = ref(null)
const managing = ref(false), installing = ref(false), details = ref(false)
const busy = ref(false), loading = ref(false), preparing = ref(false), hostLoading = ref(false)
const codes = ref([]), more = ref(false), hosts = ref([]), page = ref(1), current = ref(null)
const manifest = ref(null), target = ref('linux-amd64'), mode = ref('single')
const creating = ref(false), selected = ref(null), name = ref(''), uses = ref(10), days = ref(1)
const commandText = ref(null)
const state = { active: ['可用', 'success'], revoked: ['已吊销', 'danger'], expired: ['已过期', 'info'], exhausted: ['已用尽', 'warning'] }
const remaining = row => row.state === 'active' ? Math.max(0, row.max_uses - row.used_count) : 0
const date = value => new Date(Number(value)).toLocaleString('zh-CN', { hour12: false })
const batchMode = computed(() => selected.value?.max_uses > 1)
const availableOnly = ref(true), revealed = ref(null), revealedText = ref(null), ticket = ref(null)
const pkg = computed(() => installPackage(manifest.value, target.value, location.origin, ticket.value?.ticket))

let listRequest = 0, session = 0, secretRequest = 0, secretTimer, ticketTimer
function hideSecret() {
  secretRequest++
  clearTimeout(secretTimer)
  revealed.value = null
}
function clearTicket() {
  clearTimeout(ticketTimer)
  ticket.value = null
}
onBeforeUnmount(() => { session++; hideSecret(); clearTicket() })

async function reveal(row, copyOnly) {
  if (busy.value) return
  hideSecret()
  const request = secretRequest
  busy.value = true
  try {
    const { token } = await revealEnrollToken(row.id)
    if (request !== secretRequest || !managing.value) return
    if (copyOnly) {
      try {
        await navigator.clipboard.writeText(token)
        ElMessage.success('已复制完整注册码')
        return
      } catch { /* select the displayed value for manual copy */ }
    }
    if (request !== secretRequest) return
    revealed.value = { id: row.id, token }
    secretTimer = setTimeout(hideSecret, 30000)
    if (copyOnly) {
      await nextTick()
      if (revealedText.value) selectForCopy(revealedText.value)
    }
  } catch (e) { ElMessage.error(e.message); refresh() }
  finally { busy.value = false }
}
async function generate() {
  if (busy.value || ticket.value) return
  const batch = selected.value?.id, id = session
  clearTicket()
  busy.value = true
  try {
    const result = await (batch ? createInstallTicket(batch) : quickInstall(groupId.value))
    if (id !== session) return
    ticket.value = result
    // Clear sensitive command text after ten minutes. A copied batch command keeps its server-side lifetime.
    ticketTimer = setTimeout(clearTicket, 600000)
  } catch (e) { ElMessage.error(e.message) }
  finally { busy.value = false }
}
function refresh() {
  hideSecret()
  resetList()
  loadCodes(availableOnly.value)
}
function resetList() {
  listRequest++
  codes.value = []
  more.value = loading.value = false
}
async function loadCodes(available, append = false) {
  const request = ++listRequest
  loading.value = true
  try {
    const data = await fetchEnrollTokens(available, append ? codes.value.at(-1)?.id : null)
    if (request !== listRequest) return
    codes.value = append ? [...codes.value, ...data] : data
    more.value = data.length === 50
  } catch (e) {
    if (request === listRequest) ElMessage.error(e.message)
  } finally {
    if (request === listRequest) loading.value = false
  }
}
function manage() {
  managing.value = true
  availableOnly.value = true
  refresh()
}
function openManager() {
  installing.value = false
  manage()
}
async function install(row) {
  managing.value = false
  resetList()
  const id = ++session
  groupId.value = null
  if (!row) emit('refresh-groups')
  selected.value = row || null
  installing.value = true
  preparing.value = true
  try {
    const res = await fetch('/agent-install/manifest.json', { cache: 'no-store' })
    const data = res.ok ? await res.json() : null
    if (id === session) manifest.value = data
  } catch {
    if (id === session) manifest.value = null
  } finally {
    if (id === session) preparing.value = false
  }
}
function clearInstall() {
  session++
  clearTicket()
  selected.value = manifest.value = null
}
function newBatch() {
  hideSecret()
  groupId.value = null
  emit('refresh-groups')
  mode.value = 'single'
  name.value = ''
  days.value = 1
  uses.value = 10
  creating.value = true
}
async function create() {
  if (busy.value) return
  busy.value = true
  try {
    const result = await createEnrollToken(mode.value === 'batch' ? uses.value : 1, days.value, name.value.trim(), groupId.value)
    creating.value = false
    availableOnly.value = true
    refresh()
    revealed.value = result
    secretTimer = setTimeout(hideSecret, 30000)
    ElMessage.success('注册码已创建')
  } catch (e) { ElMessage.error(e.message) }
  finally { busy.value = false }
}
async function revoke(row) {
  if (busy.value) return
  hideSecret()
  busy.value = true
  try {
    await ElMessageBox.confirm(`吊销 #${row.id} ${row.tokenPrefix} 后，将无法继续注册或重试。已注册主机不受影响。`,
      '吊销注册码', { type: 'warning', confirmButtonText: '确认吊销' })
    await revokeEnrollToken(row.id)
    ElMessage.success('注册码已吊销')
    if (managing.value) refresh()
  } catch (e) { if (e?.message) ElMessage.error(e.message) }
  finally { busy.value = false }
}
function showHosts(row) {
  current.value = row
  hosts.value = []
  page.value = 1
  details.value = true
  loadHosts(1)
}
async function loadHosts(number) {
  const row = current.value
  hostLoading.value = true
  try {
    const data = await fetchEnrolledHosts(row.id, number)
    if (current.value !== row) return
    hosts.value = data
    page.value = number
  } catch (e) { ElMessage.error(e.message) }
  finally { if (current.value === row) hostLoading.value = false }
}
async function copy(node) {
  try {
    await navigator.clipboard.writeText(node.textContent)
    ElMessage.success('已复制')
  } catch { selectForCopy(node) }
}
function selectForCopy(node) {
  const range = document.createRange()
  range.selectNodeContents(node)
  window.getSelection().removeAllRanges()
  window.getSelection().addRange(range)
  ElMessage.info('已选中文本，请按 Ctrl+C 或 ⌘C 复制')
}
</script>

<style scoped>
.line { display:flex; gap:10px 14px; flex-wrap:wrap; align-items:center; }
.line > p:first-child { flex:1; }
.line .el-button { margin-left:0; }
.summary { background:#eff6ff; border-radius:8px; padding:14px; display:grid; gap:6px; }
.revealed { margin-top:12px; background:#eff6ff; padding:10px; border-radius:6px; }
.foot { margin-top:16px; }
.wizard { display:grid; gap:12px; grid-template-columns:minmax(0, 1fr); }
h4 { padding-top:14px; border-top:1px solid #e2e8f0; color:#0f172a; font-size:15px; }
h4:first-child { padding:0; border:none; }
p { color:#64748b; font-size:13px; line-height:1.6; overflow-wrap:anywhere; }
a, summary { color:#2563eb; cursor:pointer; }
.notice { color:#a16207; }
code, pre { background:#f1f5f9; color:#0f172a; border-radius:6px; padding:10px 14px; overflow-wrap:anywhere; white-space:pre-wrap; user-select:all; }
pre { font-size:12px; line-height:1.6; max-height:144px; overflow:auto; }
.el-input-number { width:100px; }
@media(max-width:540px) { .line { gap:8px; } .el-radio-group { gap:4px; } }
</style>
