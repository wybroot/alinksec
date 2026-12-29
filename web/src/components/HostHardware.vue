<template>
  <section class="hardware" data-block="hardware">
    <h4>硬件与网络 <small>{{ reading }}</small></h4>
    <p v-if="skew" class="clock">Agent 采样于 {{ date(resources.sampledAt) }}，与平台接收时间相差约 {{ skew }} 分钟，请核对主机时钟。</p>
    <div v-if="hardware" class="processor">
      <b>{{ hardware.cpuModel || '未识别 CPU 型号' }}</b>
      <span v-if="hardware.logicalCpus">{{ hardware.physicalCores ? hardware.physicalCores + ' 核 · ' : '' }}{{ hardware.logicalCpus }} 逻辑处理器</span>
      <span v-if="hardware.virtualization">{{ hardware.virtualization }}{{ role }}</span>
    </div>
    <div class="stats">
      <div>
        <small>内存 · 已用 / 总量</small>
        <strong>{{ bytes(resources?.memoryUsed) }} <em>/</em> {{ bytes(resources?.memoryTotal || hardware?.memoryBytes || null) }}</strong>
      </div>
      <div>
        <small>{{ hardware?.swapBytes != null ? '交换区 · 已用 / 总量' : '交换区 · 已用' }}</small>
        <strong v-if="hardware?.swapBytes === 0 && !resources?.swapUsed">未配置</strong>
        <strong v-else>{{ bytes(resources?.swapUsed) }} <template v-if="hardware?.swapBytes != null"><em>/</em> {{ bytes(hardware.swapBytes) }}</template></strong>
      </div>
      <div v-if="loads.some(Number.isFinite) || !windows">
        <small>平均负载 · 1 / 5 / 15 分钟</small>
        <strong>{{ loads.map(load => Number.isFinite(load) ? load.toFixed(2) : '—').join('　') }}</strong>
      </div>
    </div>
    <div v-if="links.length" class="links">
      <div v-for="link in visibleLinks" :key="link.name" class="adapter">
        <div class="name">
          <b>{{ link.name }}</b>
          <span v-if="link.up != null" :class="{ up: link.up }">{{ link.up ? '已启用' : '已停用' }}</span>
          <small v-if="link.mtu">MTU {{ link.mtu }}</small>
        </div>
        <div v-if="link.addresses" class="addresses">
          <div v-for="ip in link.addresses" :key="ip">{{ ip }}</div>
          <small v-if="link.mac">MAC {{ link.mac }}</small>
        </div>
        <div v-if="link.traffic" class="rates">
          <div v-for="side in ['rx', 'tx']" :key="side">
            <small>{{ side === 'rx' ? '↓ 接收' : '↑ 发送' }}</small>
            <b>{{ rate(link.traffic[side+'Rate']) }}</b>
            <small>累计 {{ bytes(link.traffic[side]) }}</small>
          </div>
        </div>
        <small v-else>未上报流量</small>
      </div>
      <button v-if="links.length > 3" type="button" :aria-expanded="expanded" @click="expanded = !expanded">
        {{ expanded ? '收起网卡' : '查看全部 ' + links.length + ' 个接口' }}
      </button>
    </div>
    <small v-if="hardware">硬件采集于 {{ date(hardware.collectedAt) }}{{ hardware.partial ? ' · 部分信息缺失或已截断' : '' }}</small>
    <small v-else>尚无硬件快照。CPU 型号、核数和网卡地址需支持硬件采集的 Agent 完成一次全量采集。</small>
    <small v-if="resources?.truncated"> · 流量仅显示前 32 个接口</small>
  </section>
</template>

<script setup>
import { computed, ref } from 'vue'
import { formatAssetBytes } from '../utils/asset-collection'
import { hostInterfaces, recentResources, parseTimestamp } from '../utils/hostTelemetry'

const props = defineProps({ hardware: Object, resources: Object, online: Boolean, windows: Boolean, now: Number, failed: Boolean })
const expanded = ref(false)
const links = computed(() => hostInterfaces(props.hardware, props.resources))
const visibleLinks = computed(() => expanded.value ? links.value : links.value.slice(0, 3))
const loads = computed(() => [props.resources?.load1, props.resources?.load5, props.resources?.load15])
const bytes = value => Number.isFinite(value) && value >= 0 ? formatAssetBytes(value) : '—'
const rate = value => Number.isFinite(value) ? bytes(value) + '/s' : '—'
const date = value => parseTimestamp(value)?.toLocaleString('zh-CN', { hour12: false }) || '—'
const role = computed(() => ({ guest: ' 虚拟环境', host: ' 宿主机' })[props.hardware?.virtualizationRole] || '')
const skew = computed(() => {
  const delta = Math.abs(props.resources?.receivedAt - props.resources?.sampledAt)
  return delta > 120000 ? Math.round(delta / 60000) : 0
})
const reading = computed(() => {
  const ts = props.resources?.receivedAt || props.resources?.sampledAt
  if (!ts) return props.failed ? '读取失败' : '暂无资源采样'
  const label = props.failed ? '刷新失败，保留采样' : props.online && recentResources(ts, props.now) ? '平台接收' : '历史采样'
  return label + '　' + date(ts)
})
</script>

<style scoped>
.hardware { padding:16px; border-radius:10px; border:1px solid #dfe8eb; margin-bottom:14px; font-size:13px; color:#264453; overflow-wrap:anywhere; font-variant-numeric:tabular-nums; }
.hardware small { color:#607783; font-size:12px; font-weight:400; line-height:1.65; }
.clock { color:#915707; font-size:12px; padding-bottom:10px; }
.hardware h4 { display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; font-size:15px; gap:4px 12px; margin:0 0 12px; }
.processor { display:flex; flex-wrap:wrap; gap:5px 14px; align-items:baseline; margin-bottom:12px; }
.processor span,.links button { color:#08776c; }
.stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(min(224px,100%),1fr)); background:#f1f7f8; border-radius:8px; margin-bottom:10px; padding:12px 16px; gap:12px; }
.stats strong { display:block; font-size:15px; margin-top:3px; }
.stats em { font-style:normal; font-weight:400; color:#8ca0aa; padding:0 3px; }
.links { margin-bottom:9px; }
.adapter { display:grid; align-items:center; gap:12px; grid-template-columns:1fr 1.45fr 2.2fr; border-bottom:1px solid #e6edef; padding:10px 4px; }
.name span { display:inline-block; font-size:11px; color:#697984; margin-left:8px; }
.name .up { color:#08776c; }
.name small { display:block; }
.addresses { font-family:ui-monospace,monospace; line-height:1.5; }
.rates { grid-column:3; display:grid; grid-template-columns:1fr 1fr; gap:8px; }
.rates b { display:block; margin:2px 0; }
.rates div:first-child b { color:#08776c; }
.rates div:last-child b { color:#365eaa; }
.links button { padding:10px 0 2px; cursor:pointer; background:none; border:0; }
@media(max-width:740px){
  .adapter { grid-template-columns:1fr; gap:6px; }
  .rates { grid-column:1; }
  .name small { display:inline; margin-left:12px; }
  .stats { padding:10px 12px; gap:7px; }
  .stats strong { font-size:14px; }
}
</style>
