const STATE_LABELS = {
  effective: '已生效',
  ready: '已就绪',
  degraded: '降级运行',
  outdated: '策略滞后',
  failed: '应用失败',
  offline: '主机离线',
  unsupported: 'Agent 不支持',
  stale: '状态过期',
  unavailable: '依赖不可用',
  disabled: '规则停用',
  not_applicable: '不适用',
  unknown: '状态未知',
}

const APPLY_LABELS = {
  applied: '已应用',
  default: '默认配置',
  failed: '应用失败',
  outdated: '版本落后',
  offline: '主机离线',
  unsupported: '旧版未上报',
  unknown: '尚未上线',
}

const ACTION_LABELS = {
  none: '无动作',
  unknown: '动作未知',
  alert_only: '仅告警',
  kill: '结束进程',
  isolate_only: '仅隔离',
  kill_and_isolate: '查杀并隔离',
  restore: '自动恢复',
  block_ip: '限时封禁',
  watch: '文件监听',
  scan_ready: '扫描就绪',
}

const ENGINE_ISSUE_LABELS = {
  rule_action_unreported: 'Agent 未上报该规则的独立动作',
  rule_status_unreported: 'Agent 仅上报引擎统计，无法确认该规则的状态和动作',
  no_enabled_rules: '未启用规则',
  events_dropped: '事件丢弃，已降级',
  fallback_polling: '事件采集不可用，降级轮询',
  unsupported_os: '当前操作系统不适用',
  no_watched_files: '无受监控文件或配置路径无效',
  firewall_reset_pending: '待清理旧封禁规则后恢复全功能',
  decoy_disabled: '未启用诱饵或行为防护',
  no_decoys_deployed: '未部署诱饵文件',
  writer_evidence_unavailable: '写入方归因受限，仅隔离/告警',
  auth_log_unavailable: '未检测到可用的 SSH 认证日志源状态',
  auth_log_missing: '认证日志文件（/var/log/secure 与 /var/log/auth.log）均不存在，请检查 SSH 日志是否写入文件',
  auth_log_unreadable: '认证日志文件不可读，请检查读取权限和路径是否为符号链接',
  auth_log_not_regular: '认证日志路径不是普通文件（拒绝跟随）',
  auth_log_cursor_invalid: '认证日志采集游标异常，请检查文件完整性、目录写权限和磁盘空间',
  auth_log_delivery_blocked: '认证日志批次交付受阻，登录防护暂停接收新日志',
  auth_log_partial_delivery_blocked: '部分认证日志源交付受阻，登录防护已降级',
  auth_log_stalled: '认证日志采集持续停滞，未能刷新日志源状态',
  auth_log_partial_stalled: '部分认证日志源采集停滞，登录防护已降级',
}

export function engineIssueLabel(issue) {
  if (!issue) return ''
  return ENGINE_ISSUE_LABELS[issue] || issue
}

export function isEffectiveState(state) {
  return state === 'effective' || state === 'ready'
}

export function isEffectiveEngine(engine) {
  return Boolean(engine && engine.applicable && engine.effective === true && isEffectiveState(engine.state))
}

export function coverageStateLabel(state) {
  return STATE_LABELS[state] || '状态未知'
}

export function coverageStateType(state) {
  if (isEffectiveState(state)) return 'success'
  if (state === 'failed' || state === 'unavailable') return 'danger'
  if (state === 'disabled' || state === 'offline' || state === 'not_applicable') return 'info'
  return 'warning'
}

export function policyApplyLabel(state) {
  return APPLY_LABELS[state] || '状态未知'
}

export function effectiveActionLabel(action) {
  return ACTION_LABELS[action] || action || '无动作'
}
