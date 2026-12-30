import { formatAssetBytes } from './asset-collection.js'

export function scanBudgetLabel(rawScope) {
  let scope
  try {
    scope = typeof rawScope === 'string' ? JSON.parse(rawScope) : rawScope
  } catch {
    return '旧任务未记录有效预算'
  }
  const fields = [
    ['time_limit_sec', n => n + ' 秒'],
    ['max_files', n => n.toLocaleString('zh-CN') + ' 个文件'],
    ['max_total_bytes', formatAssetBytes],
  ]
  const labels = fields.flatMap(([key, format]) => {
    const n = scope?.[key]
    return Number.isSafeInteger(n) && n > 0 ? [format(n)] : []
  })
  return labels.length ? '每台主机上限 · ' + labels.join(' / ') : '旧任务未记录有效预算'
}

export function reviewEvidence(rows, keyword, attentionOnly) {
  const term = keyword.trim().toLowerCase()
  return rows.filter(row => String(row.agent_id || '').toLowerCase().includes(term)
    && (!attentionOnly || row.state !== 'complete' || Number(row.late) === 1))
}

export function evidenceWarnings(row) {
  const report = row.evidence
  if (!report || typeof report !== 'object') return row.state === 'pending' ? [] : ['未收到扫描明细']
  const warnings = []
  if (report.files_skipped > 0) warnings.push('有跳过文件')
  if (report.files_failed > 0) warnings.push('有读取失败')
  if (report.budget_exhausted) warnings.push('预算耗尽')
  if (report.issues?.length) warnings.push('有覆盖限制')
  if (row.expected_engine_version && report.db_version && row.expected_engine_version !== report.db_version) {
    warnings.push('执行版本不一致')
  }
  return warnings
}
