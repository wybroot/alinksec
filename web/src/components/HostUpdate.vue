<template>
  <div class="update">
    <div>
      <strong>Agent {{ host.ver }}</strong>
      <span v-if="host.upgradePending">升级任务未结束，请先核对批次</span>
      <span v-else-if="host.upgradeContract === 1">支持远程升级与回退</span>
      <span v-else>未上报远程升级看护能力</span>
    </div>
    <el-button v-if="platform.startsWith('linux-')" size="small" type="primary" plain :disabled="host.upgradePending" @click="open">本机更新</el-button>
    <el-button link type="primary" @click="router.push('/system')">升级管理</el-button>
  </div>
  <el-dialog v-model="show" append-to-body title="本机更新 Agent" width="min(660px, 95vw)" destroy-on-close>
    <p>{{ host.host }}　{{ host.ip }}　·　{{ platform }}</p>
    <div v-loading="loading" class="contents">
      <el-alert v-if="error" type="warning" :closable="false" :title="error" />
      <template v-else-if="pkg">
        <h3>{{ from }}{{ from !== pkg.version ? ' → ' + pkg.version : '' }}</h3>
        <el-alert v-if="host.upgradePending" title="已有升级任务，请先核对批次" type="warning" :closable="false" />
        <el-alert v-else-if="host.ver === pkg.version" title="当前上报版本与安装包一致" type="success" :closable="false" />
        <el-alert v-else-if="host.ver !== from" title="主机状态已变化，请重新打开更新窗口" type="warning" :closable="false" />
        <template v-else>
          <p>仅在这台主机的 root Bash 终端执行。适用于通过控制台安装且正在运行的标准 systemd 服务。无需注册码，保留主机身份、分组和历史记录。</p>
          <p>执行后会短暂重启 Agent。更新程序先核对主机 ID、平台 CA 和当前版本，未通过启动检查时由看护服务尝试回退。</p>
          <pre ref="command">{{ pkg.command }}</pre>
          <el-button type="primary" @click="copy">复制更新命令</el-button>
        </template>
      </template>
    </div>
  </el-dialog>
</template>

<script setup>
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { hostPlatform } from '../utils/upgradeBatches'
import { localUpdatePackage } from '../utils/agentInstaller'

const props = defineProps({ host: { type: Object, required: true } })
const platform = computed(() => hostPlatform(props.host))
const router = useRouter()
const show = ref(false), loading = ref(false), error = ref(''), pkg = ref(null), from = ref('')
const command = ref(null)
async function open() {
  if (loading.value) return
  from.value = props.host.ver
  const id = props.host.agentId
  show.value = loading.value = true
  pkg.value = null
  error.value = ''
  try {
    const response = await fetch('/agent-install/manifest.json', { cache: 'no-store' })
    if (!response.ok) throw new Error()
    pkg.value = localUpdatePackage(await response.json(), platform.value, location.origin, id, from.value)
    if (!pkg.value) error.value = '尚无适用的本机更新包，请核对主机版本及安装包清单。'
  } catch {
    error.value = '安装包清单读取失败，请检查 Web 部署。'
  } finally { loading.value = false }
}
async function copy() {
  try {
    await navigator.clipboard.writeText(command.value.textContent)
    ElMessage.success('更新命令已复制')
  } catch {
    if (command.value) window.getSelection()?.selectAllChildren(command.value)
    ElMessage.warning('请手动复制选中的命令')
  }
}
</script>

<style scoped>
.update { display:flex; flex-wrap:wrap; gap:10px; align-items:center; margin:0 0 14px; padding:12px 16px; background:#f1f7f8; border-radius:9px; font-size:13px; }
.update div { flex:1 1 256px; overflow-wrap:anywhere; }
.update span { margin-left:10px; color:#596f7b; }
.contents { min-height:50px; padding-top:14px; }
.contents p { line-height:1.75; margin:10px 0; }
pre { overflow-wrap:anywhere; white-space:pre-wrap; background:#133339; color:#dcf7f1; padding:15px; line-height:1.65; font-size:12px; border-radius:8px; margin:12px 0; }
</style>
