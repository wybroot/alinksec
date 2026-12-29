import test from 'node:test'
import assert from 'node:assert/strict'
import { summarizeHashes } from '../src/utils/signatureText.js'

test('TXT preview counts distinct file hashes and ignores comments', () => {
  const hash = 'ab'.repeat(32)
  assert.deepEqual(summarizeHashes(`# review\r\n${hash}\r\n\n ${hash.toUpperCase()} \n${'0'.repeat(64)}`), { unique: 2, duplicates: 1 })
})
test('TXT preview rejects invalid input without exposing file content', () => {
  assert.throws(() => summarizeHashes('  # test\n'), /没有 SHA256/)
  assert.throws(() => summarizeHashes('# test\n\nprivate'), /^Error: 第 3 行应为一条 64 位 SHA256，尚未上传$/)
  assert.throws(() => summarizeHashes('#'.repeat(4097)), /4096/)
})
