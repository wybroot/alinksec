import { computed, ref, watch } from 'vue'
import { upstreamReleaseStatus } from '../utils/baselineUpstream.js'

// Expiry is independent of network refresh. Wake at the next deadline, even if polling fails.
export function useUpstreamClock(entries) {
  const now = ref(Date.now())
  watch(entries, (rows, _, onCleanup) => {
    let timer
    function tick() {
      now.value = Date.now()
      const next = (rows || []).reduce((earliest, row) => {
        const expires = Number(row?.expires_at)
        return expires > now.value ? Math.min(earliest, expires) : earliest
      }, Infinity)
      if (Number.isFinite(next)) timer = setTimeout(tick, Math.min(next - now.value, 2_147_483_647))
    }
    tick()
    onCleanup(() => clearTimeout(timer))
  }, { immediate: true })
  return now
}

export function useUpstreamReview(content, visible) {
  const entries = computed(() => visible.value ? content.value?.upstream : null)
  const now = useUpstreamClock(entries)
  const reason = computed(() => {
    for (const row of entries.value || []) {
      const state = upstreamReleaseStatus(row, null, now.value)
      if (!state.adoptable) return state.reason
    }
    return ''
  })
  function refusal(action) {
    if (!['approve', 'test', 'publish'].includes(action)) return ''
    // A background tab may not have run its expiry timer yet.
    now.value = Date.now()
    return reason.value
  }
  return { now, blocked: computed(() => Boolean(reason.value)), refusal }
}
