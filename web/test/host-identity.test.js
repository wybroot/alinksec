import test from 'node:test'
import assert from 'node:assert/strict'
import {
  canRotateHostCert,
  certStatusLabel,
  formatCertExpiry,
  tokenStatusLabel,
} from '../src/utils/hostIdentity.js'

test('hostIdentity helpers reflect contract, status, expiry and token states accurately', () => {
  assert.equal(certStatusLabel('active'), '当前有效')
  assert.equal(certStatusLabel('pending_activation'), '待连接激活')
  assert.equal(certStatusLabel('revoked'), '已吊销')

  assert.equal(canRotateHostCert({ identity_contract: 1, status: 1 }), true)
  assert.equal(canRotateHostCert({ identityContract: 1, status: 2 }), true)
  assert.equal(canRotateHostCert({ identity_contract: 0, status: 1 }), false)
  assert.equal(canRotateHostCert({ identity_contract: 1, status: 3 }), false)
  assert.equal(canRotateHostCert({ identity_contract: 1, status: 4 }), false)

  assert.equal(formatCertExpiry(0), '未记录')
  assert.notEqual(formatCertExpiry(1_900_000_000_000), '未记录')

  assert.equal(tokenStatusLabel({ status: 0, used_count: 0, max_uses: 1 }), '已吊销')
  assert.equal(tokenStatusLabel({ status: 1, used_count: 1, max_uses: 1 }), '已用尽')
  assert.equal(tokenStatusLabel({ status: 1, used_count: 0, max_uses: 5, expire_at: '2000-01-01T00:00:00Z' }), '已过期')
  assert.equal(tokenStatusLabel({ status: 1, used_count: 0, max_uses: 5, expire_at: '2099-01-01T00:00:00Z' }), '可用')
})
