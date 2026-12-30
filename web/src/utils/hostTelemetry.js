// SQLite CURRENT_TIMESTAMP is UTC. Preserve timestamps that already carry an offset.
export function parseTimestamp(value) {
  if (!value) return null
  const normalized = typeof value === 'string' && /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?$/.test(value)
    ? value.replace(' ', 'T') + 'Z' : value
  const date = new Date(normalized)
  return Number.isFinite(date.getTime()) ? date : null
}

export const validPercent = value => Number.isFinite(value) && value >= 0 && value <= 100

export function percent(value) {
  return validPercent(value) ? Number(value.toFixed(1)) + '%' : '—'
}

export function uptime(seconds) {
  if (!Number.isSafeInteger(seconds) || seconds <= 0) return '—'
  const days = Math.floor(seconds / 86400), hours = Math.floor(seconds / 3600) % 24
  const minutes = Math.floor(seconds / 60) % 60
  if (days) return days + ' 天 ' + hours + ' 小时'
  if (hours) return hours + ' 小时 ' + minutes + ' 分'
  return minutes ? minutes + ' 分' : seconds + ' 秒'
}

export function heartbeatSeries(samples = [], now = Date.now()) {
  const minutes = new Map()
  const end = Math.floor(now / 60000)
  for (const s of samples) {
    const minute = Math.floor(s.sampled_at / 60000)
    if (minute > end - 60 && minute <= end && (!minutes.has(minute) || minutes.get(minute).sampled_at < s.sampled_at)) minutes.set(minute, s)
  }
  const result = { labels: [], cpu: [], mem: [] }
  for (let i = end - 59; i <= end; i++) {
    const s = minutes.get(i)
    result.labels.push(new Date(i * 60000).toTimeString().slice(0, 5))
    for (const metric of ['cpu', 'mem']) {
      const value = s?.[metric + '_percent']
      result[metric].push(validPercent(value) ? value : null)
    }
  }
  return result
}

// Interface names are the only shared key. A registration IP is not an adapter identifier.
export function hostInterfaces(hardware, resources) {
  const links = new Map()
  for (const link of hardware?.interfaces || []) links.set(link.name, { ...link })
  for (const [name, traffic] of Object.entries(resources?.traffic || {})) {
    links.set(name, { ...links.get(name), name, traffic })
  }
  return [...links.values()].sort((a, b) => Number(!!b.traffic) - Number(!!a.traffic))
}

export function recentResources(sampledAt, now) {
  return Number.isFinite(sampledAt) && sampledAt > now - 90000 && sampledAt <= now + 30000
}

// Mounts may refer to the same device. Never add their capacities together.
export function diskUsage(row) {
  const total = row?.total_bytes
  const used = row?.used_bytes
  if (!Number.isFinite(total) || total <= 0 || !Number.isFinite(used) || used < 0 || used > total) return null
  return used / total * 100
}

export function busiestMount(disks) {
  let peak = null
  for (const disk of disks) {
    const usage = diskUsage(disk)
    if (usage != null && (!peak || usage > peak.usage)) peak = { ...disk, usage }
  }
  return peak
}
