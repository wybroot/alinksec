import { ElMessageBox } from 'element-plus'
import { summarizeHashes } from './signatureText.js'
import { importVirusDb } from '../api'

export async function confirmSignatureImport(file) {
  const append = /\.txt$/i.test(file.name)
  if (!append && !/\.zip$/i.test(file.name)) throw new Error('请选择 SHA256 文本或 ZIP 特征包')
  if (append && file.size > 4 * 1024 * 1024) throw new Error('SHA256 文本不能超过 4 MiB')
  const summary = append ? summarizeHashes(await file.text()) : null
  const action = append ? `追加 ${summary.unique} 条文件内去重后的 SHA256（重复 ${summary.duplicates} 条），已有人工特征和标签将保留` : '替换全部人工哈希和内部规则，旧的人工特征将被移除'
  try {
    await ElMessageBox.confirm(`导入「${file.name}」将${action}。有效库变更后会自动推送全部 Agent，请确认来源可信。`,
      append ? '追加病毒特征' : '替换人工特征库', { type: 'warning', confirmButtonText: append ? '确认追加' : '确认替换', cancelButtonText: '取消' })
  } catch { return null }
  const res = await importVirusDb(file)
  return res?.changed === false ? '有效特征无变化，未重复推送' : '特征导入成功，已提交推送，请核对在线主机同步情况'
}
