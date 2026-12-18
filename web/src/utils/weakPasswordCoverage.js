export function createWeakPasswordCoverageState() {
  return {
    rows: [],
    page: 1,
    total: 0,
    selected: null,
    loading: false,
    loadError: '',
    failedPage: null,
    stale: false,
    requestSeq: 0,
  }
}

export async function loadWeakPasswordCoveragePage(state, fetchPage, targetPage = state.page) {
  const nextPage = Math.max(1, Number(targetPage) || 1)
  const seq = ++state.requestSeq
  state.loading = true
  try {
    const data = await fetchPage(nextPage)
    if (seq !== state.requestSeq) return false
    state.rows = Array.isArray(data?.list) ? data.list : []
    state.total = Number(data?.total || 0)
    state.page = nextPage
    state.loadError = ''
    state.failedPage = null
    state.stale = false
    if (state.selected) {
      const match = state.rows.find(r => r.task_no === state.selected.task_no && r.agent_id === state.selected.agent_id)
      state.selected = match || null
    }
    return true
  } catch (e) {
    if (seq !== state.requestSeq) return false
    state.loadError = e?.message || '检测覆盖加载失败'
    state.failedPage = nextPage
    state.stale = state.rows.length > 0
    state.selected = null
    return false
  } finally {
    if (seq === state.requestSeq) state.loading = false
  }
}

export function weakPasswordStaleNotice(state) {
  if (!state.loadError) return ''
  if (!state.stale) return `第 ${state.failedPage || state.page} 页加载失败，请重试。`
  if (state.failedPage && state.failedPage !== state.page) {
    return `切换至第 ${state.failedPage} 页失败，页码已保持在第 ${state.page} 页；当前展示的是此前加载的第 ${state.page} 页旧结果，请重试刷新后再查看详情。`
  }
  return `刷新第 ${state.page} 页失败，当前保留的是此前加载的旧结果（数据可能已过期），请重试刷新后再查看详情。`
}
