<template>
  <div class="scap-picker">
    <div class="picker-controls">
      <el-select v-model="ids" multiple filterable :multiple-limit="picker.limit"
        :placeholder="picker.active ? placeholder : '请先选择已发布内容'"
        :disabled="disabled || !picker.active || picker.loading || !!picker.error">
        <el-option v-for="host in picker.options" :key="host.agent_id" :label="host.optionLabel"
          :value="host.agent_id" :disabled="!host.applicable" />
      </el-select>
      <el-button v-if="picker.active" :loading="picker.loading" :disabled="disabled" @click="picker.reload">
        {{ picker.error ? '重试加载主机' : '刷新主机' }}
      </el-button>
    </div>
    <p v-if="picker.error" role="alert">{{ picker.error }}</p>
    <div v-else role="status">
      <p v-if="picker.removed" class="removed">已移除 {{ picker.removed }} 台不再适用的主机，请核对选择。</p>
      <p>{{ picker.loading ? '正在核对主机适用性…' : picker.summary }}</p>
    </div>
  </div>
</template>

<script setup>
defineProps({ picker: { type: Object, required: true }, placeholder: String, disabled: Boolean })
const ids = defineModel({ type: Array, required: true })
</script>

<style scoped>
.scap-picker { width:100%; min-width:0; }
.picker-controls { display:flex; gap:8px; align-items:center; }
.el-select { flex:1; min-width:0; }
p { color:#64748b; font-size:12px; line-height:1.7; margin:4px 0 0; overflow-wrap:anywhere; }
.removed, [role="alert"] { color:var(--el-color-danger); }
@media (max-width:540px) { .picker-controls { flex-direction:column; align-items:flex-start; } .el-select { flex:auto; width:100%; } }
</style>
