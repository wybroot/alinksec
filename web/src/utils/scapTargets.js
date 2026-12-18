const SCAP_STATE_LABELS = {
  starting: '引擎检查中',
  disabled: '未启用',
  ready: '就绪',
  running: '执行中',
  unavailable: '不可用',
  offline: '离线',
  unsupported: 'Agent 不支持',
  stale: '状态已过期',
}

/**
 * Match RE2 full-string osVersionPattern against host os_version.
 * Supports leading RE2 inline flags such as (?i), (?m), (?s).
 */
export function matchesOsVersionPattern(pattern, osVersion) {
  if (typeof pattern !== 'string' || !pattern) return false
  let body = pattern
  let flags = ''
  const inlineFlags = body.match(/^\(\?([ims-]+)\)/)
  if (inlineFlags) {
    const enabled = inlineFlags[1].split('-')[0]
    for (const ch of enabled) {
      if ((ch === 'i' || ch === 'm' || ch === 's') && !flags.includes(ch)) flags += ch
    }
    body = body.slice(inlineFlags[0].length)
  }
  try {
    const regex = new RegExp(`^(?:${body})$`, flags)
    return regex.test(osVersion == null ? '' : String(osVersion))
  } catch {
    return false
  }
}

export function evaluateScapTarget(host, content) {
  if (!content) return { applicable: false, code: 'no_content', reason: '未选择内容' }
  if (!host) return { applicable: false, code: 'missing', reason: '主机不可用' }
  if (Number(host.os_type) !== Number(content.os_type)) {
    return { applicable: false, code: 'os_mismatch', reason: '系统类型不匹配' }
  }
  if (host.state !== 'ready') {
    return {
      applicable: false,
      code: host.state || 'not_ready',
      reason: SCAP_STATE_LABELS[host.state] || '引擎未就绪',
    }
  }
  if (typeof host.applicable === 'boolean' && host.package_id && host.package_id === content.id) {
    if (host.applicable) return { applicable: true, code: 'applicable', reason: '' }
    if (host.inapplicable_reason === 'os_version_unknown') {
      return { applicable: false, code: 'os_version_unknown', reason: '系统版本未知' }
    }
    if (host.inapplicable_reason === 'os_version_mismatch') {
      return { applicable: false, code: 'os_version_mismatch', reason: '系统版本不匹配' }
    }
    return { applicable: false, code: host.inapplicable_reason || 'inapplicable', reason: '不适用该内容' }
  }
  const pattern = content.os_version_pattern || content.metadata?.manifest?.osVersionPattern || ''
  const rawVersion = host.os_version == null ? '' : String(host.os_version)
  if (matchesOsVersionPattern(pattern, rawVersion)) {
    return { applicable: true, code: 'applicable', reason: '' }
  }
  if (!rawVersion.trim()) {
    return { applicable: false, code: 'os_version_unknown', reason: '系统版本未知' }
  }
  return { applicable: false, code: 'os_version_mismatch', reason: '系统版本不匹配' }
}

/**
 * Keeps wrong-OS and non-ready hosts out of dropdown options (matching existing UI/browser expectations)
 * while surfacing same-OS ready hosts with version mismatch/unknown as disabled options with explicit reasons.
 */
export function partitionScapTargets(targets, content) {
  if (!content || !Array.isArray(targets)) {
    return { selectOptions: [], applicableHosts: [], versionMismatchHosts: [], notReadyHosts: [] }
  }
  const selectOptions = []
  const applicableHosts = []
  const versionMismatchHosts = []
  const notReadyHosts = []

  for (const host of targets) {
    if (Number(host.os_type) !== Number(content.os_type)) continue
    const evaluation = evaluateScapTarget(host, content)
    if (host.state !== 'ready') {
      notReadyHosts.push({ ...host, ...evaluation })
      continue
    }
    const versionText = host.os_version && String(host.os_version).trim() ? host.os_version : '版本未知'
    const optionLabel = evaluation.applicable
      ? `${host.hostname} · ${host.os_version}`
      : `${host.hostname} · ${versionText}（${evaluation.reason}）`
    const entry = { ...host, ...evaluation, optionLabel }
    selectOptions.push(entry)
    if (evaluation.applicable) {
      applicableHosts.push(entry)
    } else {
      versionMismatchHosts.push(entry)
    }
  }

  return { selectOptions, applicableHosts, versionMismatchHosts, notReadyHosts }
}

export function scapTargetSummary(content, partition, limit) {
  if (!content) return `请先选择内容，再选择系统及版本匹配且原生引擎就绪的主机（最多 ${limit} 台）。`
  const pattern = content.os_version_pattern || content.metadata?.manifest?.osVersionPattern || '—'
  const parts = [`适用版本规则：${pattern}`, `可选适用主机 ${partition.applicableHosts.length} 台（最多 ${limit} 台）`]
  if (partition.versionMismatchHosts.length) {
    const unknownCount = partition.versionMismatchHosts.filter(h => h.code === 'os_version_unknown').length
    const mismatchCount = partition.versionMismatchHosts.length - unknownCount
    const detail = [
      mismatchCount ? `版本不匹配 ${mismatchCount} 台` : '',
      unknownCount ? `版本未知 ${unknownCount} 台` : '',
    ].filter(Boolean).join('、')
    parts.push(`已禁选 ${detail}`)
  }
  if (partition.notReadyHosts.length) {
    const staleCount = partition.notReadyHosts.filter(h => h.state === 'stale').length
    const otherCount = partition.notReadyHosts.length - staleCount
    const detail = [
      staleCount ? `引擎状态已过期 ${staleCount} 台` : '',
      otherCount ? `未就绪/离线 ${otherCount} 台` : '',
    ].filter(Boolean).join('、')
    parts.push(`未列出 ${detail}`)
  }
  return parts.join('；') + '。提交时服务端仍会复核就绪状态与系统版本。'
}
