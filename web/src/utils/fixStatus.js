const FIX_BASE_STATUS = {
  0: '待执行',
  1: '执行中',
  2: '已完成',
  3: '部分失败',
  4: '已取消',
  5: '待重启或复核',
}

const FIX_BASE_COLOR = {
  0: '#94a3b8',
  1: '#2563eb',
  2: '#16a34a',
  3: '#dc2626',
  4: '#64748b',
  5: '#d97706',
}

export function fixTaskStatusDisplay(row) {
  const status = Number(row?.status)
  if (Number(row?.type) === 2 && !row?.approved && status === 0) {
    return { label: '待审批', color: '#f59e0b' }
  }
  if (status === 1) {
    const running = Number(row?.cmd_running || 0)
    const received = Number(row?.cmd_received || 0)
    const sent = Number(row?.cmd_sent || 0)
    const pending = Number(row?.cmd_pending || 0)
    const dispatched = Number(row?.dispatched_records || 0)
    const isPackage = Number(row?.type) === 2
    if (running > 0) return { label: '执行中', color: '#2563eb' }
    if (received > 0) return { label: isPackage ? '执行中（Agent 已接收）' : 'Agent 已接收', color: '#0284c7' }
    if (sent > 0 || dispatched > 0) return { label: isPackage ? '执行中（已发送待接收）' : '已发送待接收', color: '#d97706' }
    if (pending > 0) return { label: isPackage ? '执行中（等待派发）' : '等待派发', color: '#64748b' }
  }
  if (status === 3) {
    const lateOk = Number(row?.late_ok_records || 0)
    const ok = Number(row?.ok_records || 0)
    const failed = Number(row?.failed_records || 0)
    if (lateOk > 0 || (ok > 0 && failed === 0)) {
      return { label: '部分失败（含迟到成功，请核对）', color: '#d97706' }
    }
  }
  return {
    label: FIX_BASE_STATUS[status] || '未知',
    color: FIX_BASE_COLOR[status] || '#64748b',
  }
}

export function fixRecordStageDisplay(record, task = null) {
  const recStatus = Number(record?.status)
  const cmdStatus = record?.command_status === null || record?.command_status === undefined
    ? null
    : Number(record.command_status)
  const retries = Number(record?.command_retry_count || 0)
  const taskStatus = Number(task?.status)
  const wasSent = Boolean(record?.command_sent_at) || retries > 0 || (cmdStatus !== null && [1, 2, 3, 4].includes(cmdStatus))

  if (recStatus === 0) {
    if (cmdStatus === 3) return { label: 'Agent 执行中', color: '#2563eb' }
    if (cmdStatus === 2) return { label: 'Agent 已接收', color: '#0284c7' }
    if (cmdStatus === 1) return { label: '已发送待接收', color: '#d97706' }
    if (cmdStatus === 6) return { label: wasSent ? '响应超时（结果待确认）' : '超时前未派发', color: '#dc2626' }
    if (cmdStatus === 5) return { label: '派发或执行失败', color: '#dc2626' }
    return { label: '等待派发', color: '#64748b' }
  }
  if (recStatus === 5) {
    if (!wasSent && (cmdStatus === null || cmdStatus === 0 || cmdStatus === 6)) {
      return { label: '超时未派发', color: '#d97706' }
    }
    return { label: '已派发，结果待确认', color: '#dc2626' }
  }
  if (recStatus === 1 && (taskStatus === 3 || cmdStatus === 6)) {
    return { label: '迟到复核成功（原任务曾超时）', color: '#d97706' }
  }
  if (recStatus === 1) return { label: '已复核完成', color: '#16a34a' }
  if (recStatus === 2) return { label: '已回滚完成', color: '#f59e0b' }
  if (recStatus === 3) return { label: '失败未回滚，需人工核查', color: '#dc2626' }
  if (recStatus === 6) return { label: '待主机重启复核', color: '#d97706' }
  if (recStatus === 7) return { label: '安装状态待复核', color: '#d97706' }
  if (recStatus === 8) return { label: '人工结束复核', color: '#64748b' }
  return { label: '状态未知', color: '#64748b' }
}
