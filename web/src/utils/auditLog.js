export const ACTION_LABELS = {
  user_created: '创建用户',
  user_create: '创建用户',
  user_updated: '编辑用户',
  user_update: '编辑用户',
  password_changed: '修改密码',
  login: '用户登录',
  login_failed: '登录失败',
  logout: '用户登出',
  protect_rule_update: '修改防护规则',
  protect_action: '下发防护处置',
  host_isolate: '主机隔离',
  host_unisolate: '解除隔离',
  uninstall_token_arm: '布防卸载口令',
  enroll_token_create: '生成注册口令',
  enroll_quick_install: '临时单机安装',
  enroll_install_ticket: '生成安装命令',
  enroll_token_reveal: '查看或复制注册码',
  host_collect_now: '触发即时采集',
  alert_handle: '标记告警处理',
  upgrade_upload: '上传升级包',
  upgrade_dispatch: '下发灰度升级',
  virus_action: '病毒查杀处置',
  fix_task_create: '创建修复任务',
  fix_task_approve: '审批修复任务',
  fix_task_cancel: '取消修复任务',
  evidence_create: '发起集中取证',
  evidence_download: '下载取证样本',
  evidence_delete: '删除取证记录',
  evidence_list: '查看取证列表',
  evidence_samples_read: '查看隔离样本清单',
  log_export: '导出原始日志',
  log_detail: '查看日志原文',
  log_search: '检索原始日志',
  report_export: '导出合规报表',
  report_snapshot_export: '导出报表快照',
  scap_export: '导出 SCAP 证据',
  scap_package_download: '下载 SCAP 包',
  advisory_raw_read: '读取厂商公告原文',
  notify_channel_create: '新增告警通道',
  notify_channel_update: '修改告警通道',
  notify_channel_delete: '删除告警通道',
  notify_channel_test: '测试告警通道',
  notify_delivery_retry: '重试告警投递',
  source_policy_update: '变更情报源策略',
  cve_decision: '变更漏洞声明',
  ops_health_check: '执行平台健康巡检',
  ops_retention_run: '执行数据归档清理',
  host_group_create: '创建主机分组',
  host_group_delete: '删除主机分组',
  host_group_assign: '分配主机分组',
  host_group_move: '批量调整主机分组',
  enroll_token_revoke: '吊销注册口令',
  agent_cert_rotate: '轮换 Agent 证书',
  agent_identity_revoke: '吊销 Agent 身份',
  agent_recovery_token_create: '生成恢复注册码',
  jwt_sessions_revoke_all: '撤销全部会话'
}

export function formatAuditAction(row) {
  const key = row?.action
  if (key && ACTION_LABELS[key]) return ACTION_LABELS[key]
  if (key) return key
  return row?.method || '—'
}

export function isCriticalAudit(row) {
  const v = row?.critical
  return v === true || v === 1 || v === '1'
}

export function formatAuditTarget(row) {
  const parts = []
  if (row?.target_type && row?.target_id) {
    parts.push(`${row.target_type}:${row.target_id}`)
  } else if (row?.target_id) {
    parts.push(String(row.target_id))
  } else if (row?.target_type) {
    parts.push(String(row.target_type))
  }
  if (row?.detail_summary) {
    parts.push(String(row.detail_summary))
  }
  return parts.length ? parts.join(' · ') : (row?.path || '—')
}

export function formatBusinessOutcome(row) {
  const hasExplicit = row?.business_ok !== undefined && row?.business_ok !== null
  const ok = hasExplicit
    ? (row.business_ok === true || row.business_ok === 1 || row.business_ok === '1')
    : (Number(row?.status || 0) >= 200 && Number(row?.status || 0) < 400)
  const errCode = row?.error_code
  if (ok && ['notify_channel_test', 'notify_delivery_retry', 'ops_retention_run'].includes(row?.action)) {
    return { label: '已受理', type: 'info', ok: true }
  }
  if (ok) {
    return { label: `成功 (${row?.status ?? 200})`, type: 'success', ok: true }
  }
  if (errCode !== undefined && errCode !== null && Number(errCode) !== 0) {
    return { label: `失败 · 错误码 ${errCode}`, type: 'danger', ok: false }
  }
  return { label: `失败 (${row?.status ?? 500})`, type: 'danger', ok: false }
}

export function formatAuditHealthWarning(health) {
  if (!health) return null
  const failures = Number(health.writeFailures || 0)
  const critFailures = Number(health.criticalWriteFailures || 0)
  if (failures <= 0 && critFailures <= 0) return null
  const parts = [`审计写入异常：累计失败 ${failures} 次（关键操作 ${critFailures} 次）`]
  if (health.lastFailureAction) parts.push(`最近动作 ${health.lastFailureAction}`)
  if (health.lastFailureReason) parts.push(String(health.lastFailureReason))
  return parts.join(' · ')
}

// Pagination uses a snapshot of the last submitted fields, not live edits.
export function auditQuery(filter) {
  const params = {}
  for (const key of ['action', 'targetId', 'commandId']) {
    const value = filter[key]?.trim()
    if (value) params[key] = value
  }
  if (typeof filter.businessOk === 'boolean') params.businessOk = filter.businessOk
  if (filter.criticalOnly) params.critical = true
  return params
}
