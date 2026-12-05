const CERT_STATUS_LABELS = {
  active: '当前有效',
  pending_activation: '待连接激活',
  rotation_requested: '等待 Agent 提交 CSR',
  fulfilled: '已签发待切换',
  superseded: '已被轮换替代',
  revoked: '已吊销',
}

export function certStatusLabel(status) {
  return CERT_STATUS_LABELS[status] || status || '未知'
}

export function canRotateHostCert(host) {
  if (!host) return false
  const status = Number(host.status)
  return Number(host.identity_contract || host.identityContract || 0) === 1
    && status !== 3
    && status !== 4
}

export function formatCertExpiry(expiresAtMs) {
  const value = Number(expiresAtMs || 0)
  if (!Number.isFinite(value) || value <= 0) return '未记录'
  return new Date(value).toLocaleString()
}

export function tokenStatusLabel(row) {
  if (!row) return '未知'
  if (Number(row.status) !== 1) return '已吊销'
  const used = Number(row.used_count || 0)
  const max = Number(row.max_uses || 0)
  if (max > 0 && used >= max) return '已用尽'
  if (row.expire_at && new Date(row.expire_at).getTime() <= Date.now()) return '已过期'
  return '可用'
}
