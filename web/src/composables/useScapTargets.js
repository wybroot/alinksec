import { computed, onScopeDispose, reactive, ref, shallowRef, watch } from 'vue'
import { fetchScapTargets } from '../api/index.js'
import { partitionScapTargets, scapTargetSummary } from '../utils/scapTargets.js'

// Each dialog owns its selection and its in-flight package query.
export function useScapTargets(content, limit) {
  const rows = shallowRef([])
  const ids = ref([])
  const loading = ref(false)
  const error = ref('')
  const partition = computed(() => partitionScapTargets(rows.value, content.value))
  const validIds = computed(() => new Set(partition.value.applicableHosts.map(host => host.agent_id)))
  const canSubmit = computed(() => !loading.value && !error.value && ids.value.length > 0 &&
    ids.value.length <= limit && ids.value.every(id => validIds.value.has(id)))
  let sequence = 0

  async function reload() {
    const current = ++sequence
    const packageId = content.value?.id
    rows.value = []
    error.value = ''
    loading.value = !!packageId
    if (!packageId) return
    try {
      const data = await fetchScapTargets(packageId)
      if (current !== sequence) return
      if (!Array.isArray(data) || data.some(host => host?.package_id !== packageId || typeof host.applicable !== 'boolean')) {
        throw new Error('未收到当前内容的主机适用性结果，请确认服务端版本后重试。')
      }
      rows.value = data
      ids.value = ids.value.filter(id => validIds.value.has(id))
    } catch (e) {
      if (current !== sequence) return
      ids.value = []
      error.value = e.message || '无法读取主机适用性，请重试。'
    } finally {
      if (current === sequence) loading.value = false
    }
  }

  watch(() => content.value?.id, () => {
    ids.value = []
    reload()
  }, { immediate: true, flush: 'sync' })
  onScopeDispose(() => { sequence++ })

  return reactive({
    ids, loading, error, canSubmit, reload,
    options: computed(() => partition.value.selectOptions),
    summary: computed(() => scapTargetSummary(content.value, partition.value, limit)),
  })
}
