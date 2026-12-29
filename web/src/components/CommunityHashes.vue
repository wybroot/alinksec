<template>
  <section class="community">
    <div class="heading">
      <div>
        <strong>社区恶意文件 SHA-256</strong>
        <el-tag size="small" :type="source.enabled ? 'success' : 'info'">{{ source.retired ? '已退役' : source.enabled ? '定时更新已开启' : '定时更新关闭' }}</el-tag>
      </div>
      <div class="actions">
        <el-button link type="primary" @click="$emit('history', source.id)">查看记录</el-button>
        <template v-if="admin && !source.retired">
          <el-button plain @click="$emit('schedule', source)">设置定时更新</el-button>
          <el-button type="primary" :loading="reading" :disabled="busy || publishing || !!source.configurationIssue || source.status === 'running'" @click="preview">预览社区清单</el-button>
        </template>
      </div>
    </div>
    <p>来自 <a href="https://github.com/romainmarcoux/malicious-hash" target="_blank" rel="noopener noreferrer">romainmarcoux/malicious-hash</a> 的聚合清单，只识别内容完全相同的文件。请核对上游条款和误报风险。</p>
    <el-alert v-if="quarantined && !source.retired" title="来源已隔离。同步后仅保留候选，解除隔离前不参与检测。" type="info" :closable="false" />
    <p v-if="source.status === 'running'">正在下载、校验并合并分片，完成后自动刷新。</p>
    <p v-else-if="source.success_at">上次成功检查 {{ date(source.success_at) }} · 本源 {{ count(source.entry_count) }} 条 · 版本 {{ source.cursor?.slice(0, 12) }}</p>
    <p v-else-if="!source.retired">{{ admin ? '预览只读取清单目录，不会导入或下发。' : '由管理员预览、导入或设置更新计划。' }}</p>
    <el-alert v-if="source.configurationIssue || source.error || failure" :title="source.configurationIssue || failure || source.error" type="error" :closable="false" />
    <el-dialog v-model="visible" title="社区清单预览" width="min(540px, calc(100% - 24px))" :close-on-click-modal="false" :show-close="!publishing" :close-on-press-escape="!publishing">
      <template v-if="data">
        <div class="metrics">
          <div>预计原始行数<b>{{ count(data.rows) }}</b></div>
          <div>当前本源哈希<b>{{ count(data.previous) }}</b></div>
          <div>有效库上限<b>{{ count(data.maxHashes) }}</b></div>
        </div>
        <p v-if="quarantined">本源当前已隔离，导入后请在来源信任与冲突中复核。</p>
        <p>{{ data.parts }} 个分片 · {{ (data.bytes / 1048576).toFixed(2) }} MiB · 快照 {{ data.snapshot.slice(0, 12) }}</p>
        <p>当前有效库共 {{ count(effective) }} 条哈希。以上行数由文件大小估算，实际数量以校验、去重和来源策略合并结果为准。超限时保留旧库。</p>
        <el-alert v-if="data.snapshot === source.cursor" title="当前已是此快照，无需重复导入" type="success" :closable="false" />
        <template v-else>
          <el-alert v-if="data.rows < data.previous * 0.8" title="预计条目减少超过 20%，请核对上游是否完整" type="error" :closable="false" />
          <el-alert title="仅替换本社区来源，保留人工和其他来源。有效库变更会推送全部 Agent，误报可能触发自动隔离。请先检查实时防护策略。" type="warning" :closable="false" show-icon />
          <p>本次导入不会更改定时更新计划。</p>
        </template>
      </template>
      <template #footer>
        <el-button :disabled="publishing" @click="visible = false">取消</el-button>
        <el-button v-if="data && data.snapshot !== source.cursor" type="primary" :disabled="busy || source.retired || source.status === 'running'" :loading="publishing" @click="publish">确认单次导入</el-button>
      </template>
    </el-dialog>
  </section>
</template>

<script setup>
import { ref } from 'vue'
import { ElMessage } from 'element-plus'
import { previewLibrary, synchronizeLibrary } from '../api'

const props = defineProps({ source: { type: Object, required: true }, admin: Boolean, quarantined: Boolean, busy: Boolean, effective: Number })
const emit = defineEmits(['history', 'schedule', 'changed'])
const data = ref(null), reading = ref(false), publishing = ref(false), visible = ref(false), failure = ref('')
const count = value => Number(value || 0).toLocaleString('zh-CN')
const date = value => new Date(value).toLocaleString('zh-CN', { hour12: false })

async function preview() {
  reading.value = true
  failure.value = ''
  try {
    data.value = await previewLibrary(props.source.id)
    visible.value = true
  } catch (e) { failure.value = e.message }
  finally { reading.value = false }
}
async function publish() {
  publishing.value = true
  try {
    const result = await synchronizeLibrary(props.source.id, { snapshot: data.value.snapshot })
    if (result.accepted) {
      visible.value = false
      ElMessage.success('已提交单次导入，可在执行记录中查看结果')
    } else ElMessage.info('已有同步任务正在执行，请稍后重试')
    emit('changed')
  } catch (e) { ElMessage.error(e.message) }
  finally { publishing.value = false }
}
</script>

<style scoped>
.community { margin: 16px 0; padding: 16px; border: 1px solid #cde2fa; border-radius: 10px; background: #f5f9ff; }
.heading, .heading > div { display: flex; align-items: center; flex-wrap: wrap; gap: 10px; }
.heading { justify-content: space-between; }
.actions .el-button { margin: 0; }
p { margin: 8px 0 0; font-size: 13px; color: #475569; line-height: 1.65; overflow-wrap: anywhere; }
a { color: #1d60b3; }
.el-alert { margin-top: 12px; }
.metrics { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; font-size: 12px; }
.metrics b { display: block; margin-top: 5px; font: 600 clamp(16px, 4vw, 22px) system-ui; color: #1e3a5f; }
@media (max-width: 600px) {
  .community { padding: 12px; }
  .actions { width: 100%; }
  .actions .el-button { flex: auto; }
}
</style>
