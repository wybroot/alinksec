import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

import {
  getOpenAlertCount,
  setOpenAlertCount,
  decrementOpenAlertCount,
  resetOpenAlertCount,
  subscribeOpenAlertCount,
} from '../src/utils/alertBadge.js'
import {
  clearSession,
  fetchAlertPage,
  fetchDashboard,
  fetchScreen,
  fetchHostSoftware,
  fetchFixTasks,
  fetchWeakpwds,
  fetchVulnTasks,
  fetchPortFindings,
  fetchVirus,
  fetchVirusTasks,
  handleAlert,
} from '../src/api/index.js'

const webRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')

test('MainLayout no longer hardcodes badge value 17 and subscribes to open alert store', () => {
  const layout = readFileSync(resolve(webRoot, 'src/layout/MainLayout.vue'), 'utf8')
  assert.equal(layout.includes(':value="17"'), false)
  assert.equal(layout.includes('subscribeOpenAlertCount'), true)
})

test('alertBadge store updates from dashboard, screen, open alert page, decrement, and clearSession', async () => {
  const oldFetch = globalThis.fetch
  const oldStorage = globalThis.localStorage
  globalThis.localStorage = { getItem: () => null, setItem: () => {}, removeItem: () => {} }
  resetOpenAlertCount()

  const seen = []
  const unsubscribe = subscribeOpenAlertCount((v) => seen.push(v))
  assert.equal(getOpenAlertCount(), null)

  globalThis.fetch = async (url) => {
    if (url === '/api/dashboard/summary') {
      return { ok: true, status: 200, json: async () => ({ code: 0, data: { hosts: { online: 1, total: 2 }, alerts: { open: 6, bySeverity: [] } } }) }
    }
    if (url.startsWith('/api/dashboard/alert-trend') || url.startsWith('/api/dashboard/screen-trend') || url === '/api/dashboard/event-distribution' || url === '/api/dashboard/baseline-categories' || url.startsWith('/api/dashboard/top-hosts') || url === '/api/protect/engines' || url === '/api/protect/status') {
      return { ok: true, status: 200, json: async () => ({ code: 0, data: [] }) }
    }
    if (url.startsWith('/api/alerts')) {
      return { ok: true, status: 200, json: async () => ({ code: 0, data: { list: [{ id: 1, severity_level: 4, last_time: '2026-12-07T00:00:00Z' }], total: 9 } }) }
    }
    if (url.startsWith('/api/alerts/1/handle')) {
      return { ok: true, status: 200, json: async () => ({ code: 0, data: {} }) }
    }
    throw new Error('Unexpected fetch ' + url)
  }

  try {
    const dash = await fetchDashboard()
    assert.equal(dash.eventsTotal, 9)
    assert.equal(getOpenAlertCount(), 6)

    await fetchScreen()
    assert.equal(getOpenAlertCount(), 6)

    setOpenAlertCount(0)
    assert.equal(getOpenAlertCount(), 0)

    await fetchAlertPage({ page: 1, size: 100, tab: 'open' })
    assert.equal(getOpenAlertCount(), 9)

    await handleAlert(1, '标记已处理')
    assert.equal(getOpenAlertCount(), 8)

    clearSession()
    assert.equal(getOpenAlertCount(), null)
    assert.deepEqual(seen, [null, 6, 0, 9, 8, null])
  } finally {
    unsubscribe()
    resetOpenAlertCount()
    globalThis.fetch = oldFetch
    globalThis.localStorage = oldStorage
  }
})

test('fetchHostSoftware reads X-Total-Count header and falls back cleanly when omitted', async () => {
  const oldFetch = globalThis.fetch
  const oldStorage = globalThis.localStorage
  globalThis.localStorage = { getItem: () => null }
  const requested = []

  globalThis.fetch = async (url) => {
    requested.push(url)
    const headers = url.includes('keyword=openssl')
      ? new Headers({ 'X-Total-Count': '245' })
      : undefined
    return {
      ok: true,
      status: 200,
      headers,
      json: async () => ({ code: 0, data: [{ name: 'openssl', version: '3.0.2' }] }),
    }
  }

  try {
    const withHeader = await fetchHostSoftware('host-1', { keyword: 'openssl', page: 2, size: 50 })
    assert.equal(requested[0], '/api/hosts/host-1/software?page=2&size=50&keyword=openssl')
    assert.equal(withHeader.total, 245)
    assert.equal(withHeader.list.length, 1)

    const withoutHeader = await fetchHostSoftware('host-1', { page: 1, size: 100 })
    assert.equal(withoutHeader.total, null)
    assert.equal(withoutHeader.list.length, 1)
  } finally {
    globalThis.fetch = oldFetch
    globalThis.localStorage = oldStorage
  }
})

test('paginated console API wrappers pass page, size, and filter params beyond page 1', async () => {
  const oldFetch = globalThis.fetch
  const oldStorage = globalThis.localStorage
  globalThis.localStorage = { getItem: () => null }
  const paths = []

  globalThis.fetch = async (url) => {
    paths.push(url)
    if (url === '/api/virus/stats') {
      return { ok: true, status: 200, json: async () => ({ code: 0, data: { findings30d: 1, quarantined: 0, todo: 1, realtime: {} } }) }
    }
    if (url === '/api/virus/db') {
      return { ok: true, status: 200, json: async () => ({ code: 0, data: [] }) }
    }
    return { ok: true, status: 200, json: async () => ({ code: 0, data: { list: [{ id: 1 }], total: 42 } }) }
  }

  try {
    await fetchFixTasks({ page: 3, size: 20, taskNoPrefix: 'WU' })
    await fetchWeakpwds(2, 20)
    await fetchVulnTasks(4, 20)
    await fetchPortFindings({ risky: true, keyword: '6379', page: 2, size: 20 })
    const v = await fetchVirus('0', { page: 2, size: 20 })
    assert.equal(v.findingsTotal, 42)
    await fetchVirusTasks(3, 20)

    assert.equal(paths.includes('/api/fix/tasks?page=3&size=20&taskNoPrefix=WU'), true)
    assert.equal(paths.includes('/api/vuln/weakpwds?page=2&size=20'), true)
    assert.equal(paths.includes('/api/vuln/tasks?page=4&size=20'), true)
    assert.equal(paths.includes('/api/vuln/ports?page=2&size=20&risky=true&keyword=6379'), true)
    assert.equal(paths.includes('/api/virus/findings?page=2&size=20&status=0'), true)
    assert.equal(paths.includes('/api/virus/tasks?page=3&size=20'), true)
  } finally {
    globalThis.fetch = oldFetch
    globalThis.localStorage = oldStorage
  }
})
