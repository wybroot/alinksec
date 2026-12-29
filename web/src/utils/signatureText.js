// Match SignaturePackage.plainHashes. The server validates the uploaded bytes again.
export function summarizeHashes(text) {
  const unique = new Set()
  let entries = 0, number = 0
  for (let start = 0; start < text.length;) {
    const end = text.indexOf('\n', start)
    const raw = text.slice(start, end < 0 ? text.length : end)
    start += raw.length + 1
    number++
    if (raw.length > 4096) throw new Error(`第 ${number} 行超过 4096 个字符`)
    const line = raw.trim()
    if (!line || line.startsWith('#')) continue
    if (!/^[a-f0-9]{64}$/i.test(line)) throw new Error(`第 ${number} 行应为一条 64 位 SHA256，尚未上传`)
    unique.add(line.toLowerCase())
    entries++
  }
  if (!entries) throw new Error('清单中没有 SHA256，尚未上传')
  return { unique: unique.size, duplicates: entries - unique.size }
}
