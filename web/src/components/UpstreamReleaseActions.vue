<template>
  <div class="release-actions">
    <el-button v-if="row.package_id" link type="primary" @click="$emit('candidate', row)">查看候选版本</el-button>
    <el-button v-if="admin && row.state === 'failed' && row.remote_status === 'active'" link :disabled="!canRetry" @click="$emit('retry', row)">重新尝试</el-button>
    <el-button link @click="$emit('receipt', row.first_receipt)">首次签名凭据</el-button>
    <el-button v-if="row.import_receipt && row.import_receipt !== row.first_receipt && row.import_receipt !== row.current_receipt" link @click="$emit('receipt', row.import_receipt)">导入签名凭据</el-button>
    <el-button v-if="row.current_receipt !== row.first_receipt" link @click="$emit('receipt', row.current_receipt)">当前签名凭据</el-button>
    <el-button v-if="row.package_id" link @click="$emit('artifact', row)">下载原件</el-button>
  </div>
</template>

<script setup>
defineProps({ row: { type: Object, required: true }, admin: Boolean, canRetry: Boolean })
defineEmits(['candidate', 'retry', 'artifact', 'receipt'])
</script>

<style scoped>
.release-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.release-actions .el-button { margin: 0; }
@media (max-width: 760px) {
  .release-actions { border-top: 1px solid #e2e8f0; padding-top: 6px; }
  .release-actions .el-button { min-height: 34px; }
}
</style>
