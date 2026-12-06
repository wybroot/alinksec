/*
 * Open alert count store shared between MainLayout badge and alert/dashboard fetches.
 * Remains null when not yet fetched or unknown so the UI never displays stale or fake counts.
 */

let openAlertCount = null
const listeners = new Set()

function normalizeCount(value) {
  if (value === null || value === undefined || value === '') return null
  const num = Number(value)
  if (!Number.isFinite(num) || num < 0) return null
  return Math.floor(num)
}

function notify() {
  for (const listener of listeners) {
    listener(openAlertCount)
  }
}

export function getOpenAlertCount() {
  return openAlertCount
}

export function setOpenAlertCount(value) {
  const next = normalizeCount(value)
  if (next === null) return openAlertCount
  if (next !== openAlertCount) {
    openAlertCount = next
    notify()
  }
  return openAlertCount
}

export function decrementOpenAlertCount() {
  if (openAlertCount === null || openAlertCount <= 0) return openAlertCount
  openAlertCount -= 1
  notify()
  return openAlertCount
}

export function resetOpenAlertCount() {
  if (openAlertCount !== null) {
    openAlertCount = null
    notify()
  }
}

export function subscribeOpenAlertCount(listener) {
  listeners.add(listener)
  listener(openAlertCount)
  return () => {
    listeners.delete(listener)
  }
}
