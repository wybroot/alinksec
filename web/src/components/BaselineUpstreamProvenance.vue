<template>
  <div v-if="entries?.length" class="provenance">
    <div v-for="entry in entries" :key="entry.release_id">
      <p>签名来源：<router-link :to="{ path: '/baseline-upstreams', query: { source: entry.source_id } }">{{ entry.source_id }}</router-link> · 序号 {{ entry.sequence }}</p>
      <p class="hash">下载原件 SHA256：{{ entry.download_sha256 }}</p>
      <p>签名索引有效至：{{ Number(entry.expires_at) > 0 ? new Date(Number(entry.expires_at)).toLocaleString() : '未知' }}
        <el-tag :type="status(entry).tagType">{{ status(entry).label }}</el-tag></p>
      <el-alert v-if="!status(entry).adoptable" :title="status(entry).reason" type="warning" :closable="false" />
    </div>
  </div>
</template>
<script setup>
import { upstreamReleaseStatus } from '../utils/baselineUpstream'
const props = defineProps({ entries: Array, nowMs: Number })
const status = entry => upstreamReleaseStatus(entry, null, props.nowMs)
</script>
<style scoped>
.provenance{margin:16px 0;padding:12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;overflow-wrap:anywhere}.provenance p{margin:6px 0;font-size:13px}.hash{font-family:monospace;font-size:12px}a{color:#2563eb}
</style>
