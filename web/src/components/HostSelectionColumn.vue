<template>
  <el-table-column width="48" align="center">
    <template #header>
      <el-checkbox aria-label="选择本页主机" :disabled="!eligible.length"
        :model-value="!!eligible.length && count === eligible.length" :indeterminate="count > 0 && count < eligible.length"
        @change="toggle(eligible, $event)" />
    </template>
    <template #default="{ row }">
      <el-checkbox :aria-label="'选择主机 ' + (row.host || row.agentId)" :disabled="!canSelect(row)"
        :model-value="ids.has(row.agentId)" @change="toggle([row], $event)" />
    </template>
  </el-table-column>
</template>

<script setup>
import { computed } from 'vue'
import { ElMessage } from 'element-plus'

const props = defineProps({ rows: Array, excludeGroup: Number })
const selected = defineModel({ type: Array, required: true })
const ids = computed(() => new Set(selected.value.map(h => h.agentId)))
const canSelect = row => props.excludeGroup == null || row.groupId !== props.excludeGroup
const eligible = computed(() => props.rows.filter(canSelect))
const count = computed(() => eligible.value.filter(h => ids.value.has(h.agentId)).length)

function toggle(rows, checked) {
  // Keep the original group snapshot across pagination and background host refreshes.
  const next = new Map(selected.value.map(h => [h.agentId, h]))
  for (const row of rows) {
    if (!checked) next.delete(row.agentId)
    else if (!next.has(row.agentId)) next.set(row.agentId, { ...row })
  }
  if (next.size > 100) return ElMessage.warning('每次最多调整 100 台主机，请分批操作')
  selected.value = [...next.values()]
}
</script>
