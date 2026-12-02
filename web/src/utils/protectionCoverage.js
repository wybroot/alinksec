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
  alert_only: '仅告警',
  kill: '结束进程',
  isolate_only: '仅隔离',
  kill_and_isolate: '查杀并隔离',
  restore: '自动恢复',
  block_ip: '限时封禁',
  watch: '文件监听',
  scan_ready: '扫描就绪',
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
