function isConfiguredFlag(value) {
  return !(value === false || value === 0 || value === '0')
}

export function upstreamReleaseStatus(release, detailOrSource = null, nowMs = Date.now()) {
  const configuredValue = detailOrSource && Object.hasOwn(detailOrSource, 'configured')
    ? detailOrSource.configured
    : release?.configured
  const configured = isConfiguredFlag(configuredValue)
  const sourceConfig = String(detailOrSource?.config_hash ?? release?.source_config ?? '')
  const receiptConfig = String(release?.receipt_config ?? '')
  const remoteStatus = String(release?.remote_status || '')
  const withdrawn = remoteStatus === 'withdrawn' || (remoteStatus !== '' && remoteStatus !== 'active')
  const configChanged = Boolean(sourceConfig && receiptConfig && receiptConfig !== sourceConfig)
  const expiresAt = Number(release?.expires_at || 0)
  const expired = !Number.isFinite(expiresAt) || expiresAt <= nowMs

  if (!configured) {
    return {
      adoptable: false,
      code: 'unconfigured',
      label: '来源配置已移除',
      tagType: 'warning',
      reason: '来源配置已移除，候选版本暂不能继续审核、测试或发布；已发布规则可人工撤回，历史任务可继续查询。',
    }
  }
  if (withdrawn) {
    return {
      adoptable: false,
      code: 'withdrawn',
      label: '上游已撤回',
      tagType: 'warning',
      reason: '上游内容已撤回，候选版本暂不能继续审核、测试或发布；已发布规则可人工撤回。',
    }
  }
  if (configChanged) {
    return {
      adoptable: false,
      code: 'config_changed',
      label: '信任配置已变更',
      tagType: 'warning',
      reason: '来源信任配置（公钥、地址或包范围）已变更，需启用来源并接受按新配置签发且序号递增的索引后才能继续审核、测试或发布。',
    }
  }
  if (expired) {
    return {
      adoptable: false,
      code: 'expired',
      label: '索引已过期',
      tagType: 'warning',
      reason: '签名索引已过期，候选版本需在来源恢复并同步有效索引后继续审核、测试或发布。',
    }
  }
  return {
    adoptable: true,
    code: 'active',
    label: '有效',
    tagType: 'info',
    reason: '',
  }
}

export function upstreamSourceTrustMismatch(detail) {
  if (!detail || !isConfiguredFlag(detail.configured)) return false
  const sourceConfig = String(detail.config_hash || '')
  if (!sourceConfig) return false
  const receiptConfig = String(detail.receipt?.receipt_config || '')
  if (receiptConfig && receiptConfig !== sourceConfig) return true
  return Array.isArray(detail.releases) && detail.releases.some(
    r => r && r.remote_status === 'active' && r.receipt_config && String(r.receipt_config) !== sourceConfig
  )
}
