# 命令链路轻量验证证据

日期：2026-12-03；源码基线：`44ccc3813ff4b539c8504ccbc86c1d90c08d327c`；Windows，Node v22.17.1，使用仓库 `tools/protoc/bin/protoc.exe`。验证串行，Node 堆上限 128 MiB；不启动应用、数据库服务、容器或编译任务，不执行真实终止、安装或配置修改。

## 实际观察

| 探针 | 结果 | 证明范围 |
| --- | --- | --- |
| 生产 proto 编码并按源码规则清空 issued_at 后计算 SHA-256 | 仅时间戳变化相同；特征库令牌／扫描时限／软件包令牌／升级令牌四类变化均不同 | 证明载荷身份冲突的输入条件；不是实际 Go CheckOrBegin 或网络重试联调 |
| 提取 CommandRepository 真实 SQL，在内存 SQLite 建五种状态 | 超时查询仅返回 SENT；重连查询仅返回 PENDING；超时 UPDATE 对 RECEIVED／RUNNING 均为 0 行 | 证明选择与更新条件；不证明调度时序、Spring 事务或 PostgreSQL 并发 |
| 提取 FixTaskService.stopTask 真实 SQL，对照 CONFIG 与 PACKAGE | 两者任务 status=3、记录 status=5；CONFIG command_id=NULL 且命令仍 PENDING；PACKAGE 关联命令为 FAILED | 证明配置命令无法被该超时 SQL 命中；真实连接恢复后的动作是源码结论，未执行 |

首次协议探针因夹具中嵌套 JSON 转义错误而失败，修正夹具后五种对照全部重跑成功。配置关联探针先以空字符串演示，随后按 V013 的真实可空列改为 NULL 并重跑，最终结论以上述 NULL 夹具为准。没有将失败尝试计为通过。

## 可重放脚本

从仓库根目录将下列 JavaScript 通过 stdin 交给 `node --max-old-space-size=128 --experimental-sqlite --input-type=module`。脚本只读源文件，创建内存数据库并调用 protoc 编码，不修改工作区。非 Windows 平台需调整 protoc 路径。

```js
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import assert from 'node:assert/strict';

const serviceRoot = 'server/alinksec-service/src/main/java/com/alinksec/service/';
const dedup = readFileSync('agent/internal/comm/dedup.go', 'utf8');
assert(dedup.includes('clone.IssuedAt = 0'));
assert(dedup.includes('proto.MarshalOptions{Deterministic: true}'));
assert(dedup.includes('entry.record.Digest != digest'));
const protoc = resolve('tools/protoc/bin/protoc.exe');
const digest = text => createHash('sha256').update(execFileSync(protoc,
  ['--proto_path=proto', '--encode=alinksec.v1.Command', 'proto/agent.proto'],
  { input: text.replace(/issued_at:\s*\d+\s*/g, ''), timeout: 10000, windowsHide: true }
)).digest('hex');
const signature = token => 'cmd_id: "probe" signature_update {db_version: "v1" download_url: "https://example.invalid/db?token=' + token + '"}';
const scan = seconds => 'cmd_id: "probe" virus_scan {task_id: "1" time_limit_sec: ' + seconds + '}';
const upgrade = token => 'cmd_id: "probe" agent_upgrade {version: "v1" download_url: "https://example.invalid/a?token=' + token + '"}';
const packageCommand = token => 'cmd_id: "probe" vuln_fix {task_id: "1" fixes {type: PACKAGE ref_id: "1" payload: ' + JSON.stringify(JSON.stringify({download_url: 'https://example.invalid/p?token=' + token})) + '}}';
const variants = [
  ['timestamp_only', 'issued_at: 1000 ' + signature('old'), 'issued_at: 2000 ' + signature('old'), true],
  ['signature_token_refresh', signature('old'), signature('new'), false],
  ['virus_scan_remaining_time', scan(7200), scan(7160), false],
  ['package_download_token', packageCommand('old'), packageCommand('new'), false],
  ['upgrade_token_before_journal', upgrade('old'), upgrade('new'), false]
];
const digestResults = variants.map(([name, a, b, expected]) => {
  const first = digest(a), retry = digest(b);
  assert.equal(first === retry, expected);
  return { name, digestEqual: first === retry, first, retry };
});

const repository = readFileSync(serviceRoot + 'command/CommandRepository.java', 'utf8');
function repositorySql(name) {
  const start = repository.indexOf(' ' + name + '(');
  assert(start >= 0);
  const next = repository.indexOf('\n    public ', start + 1);
  const body = repository.slice(start, next < 0 ? repository.length : next);
  const match = body.match(/"""([\s\S]*?)"""/);
  assert(match);
  return match[1];
}
const commandDb = new DatabaseSync(':memory:');
commandDb.exec('CREATE TABLE t_command(id INTEGER PRIMARY KEY, cmd_id TEXT, agent_id TEXT, status INTEGER, retry_count INTEGER, created_at TEXT, sent_at TEXT, finished_at TEXT, result TEXT)');
const put = commandDb.prepare('INSERT INTO t_command(cmd_id,agent_id,status,retry_count,created_at,sent_at) VALUES(?,?,?,?,?,?)');
for (const [name, status, retry] of [['pending',0,0],['sent',1,0],['received',2,0],['running',3,0],['retry_exhausted',1,3]])
  put.run(name, 'agent-a', status, retry, '2000-01-01 00:00:00', '2000-01-01 00:00:00');
const due = commandDb.prepare(repositorySql('findAckTimedout')).all(1, '2000-01-02 00:00:00').map(r => r.cmd_id);
const pending = commandDb.prepare(repositorySql('findPendingByAgent')).all('agent-a', 0).map(r => r.cmd_id);
assert.deepEqual(due, ['sent', 'retry_exhausted']);
assert.deepEqual(pending, ['pending']);
const timeoutUpdates = ['pending','sent','received','running','retry_exhausted'].map(id => {
  const changed = Number(commandDb.prepare(repositorySql('markTimeout')).run(6, '{"reason":"ack-timeout"}', id, 1).changes);
  assert.equal(changed, ['sent','retry_exhausted'].includes(id) ? 1 : 0);
  return { id, changed };
});
commandDb.close();

const fixSource = readFileSync(serviceRoot + 'fix/FixTaskService.java', 'utf8');
const migration = readFileSync('server/alinksec-bootstrap/src/main/resources/db/common/V013__vulnerability_remediation_state.sql', 'utf8');
assert(migration.includes('ALTER TABLE t_fix_record ADD COLUMN command_id VARCHAR(64);'));
const start = fixSource.indexOf('private void stopTask(');
assert(start >= 0);
const stopBody = fixSource.slice(start, fixSource.indexOf('\n    private ', start + 1));
const stopSql = Array.from(stopBody.matchAll(/jdbc\.update\("([^"]+)"/g), m => m[1]);
assert.equal(stopSql.length, 4);
const fixDb = new DatabaseSync(':memory:');
fixDb.exec('CREATE TABLE t_fix_task(id INTEGER PRIMARY KEY,status INTEGER,failure_reason TEXT,cancelled_by INTEGER,finished_at TEXT); CREATE TABLE t_command(cmd_id TEXT,status INTEGER,finished_at TEXT,result TEXT); CREATE TABLE t_fix_record(task_id INTEGER,command_id VARCHAR(64),status INTEGER,log TEXT,finished_at TEXT); CREATE TABLE t_agent_download_token(fix_task_id INTEGER)');
for (const [id, kind] of [[1,'config'],[2,'package']]) {
  fixDb.prepare('INSERT INTO t_fix_task(id,status) VALUES(?,1)').run(id);
  fixDb.prepare('INSERT INTO t_command(cmd_id,status) VALUES(?,0)').run(kind + '-cmd');
  if (kind === 'config') fixDb.prepare('INSERT INTO t_fix_record(task_id,status) VALUES(?,0)').run(id);
  else fixDb.prepare('INSERT INTO t_fix_record(task_id,command_id,status) VALUES(?,?,0)').run(id, kind + '-cmd');
  fixDb.prepare(stopSql[0]).run(3, 'deadline exceeded', null, id);
  fixDb.prepare(stopSql[1]).run('{"reason":"deadline exceeded"}', id);
  fixDb.prepare(stopSql[2]).run('deadline exceeded', id);
  fixDb.prepare(stopSql[3]).run(id);
}
const commands = fixDb.prepare('SELECT cmd_id,status FROM t_command ORDER BY cmd_id').all();
const records = fixDb.prepare('SELECT task_id,command_id,status FROM t_fix_record ORDER BY task_id').all();
const tasks = fixDb.prepare('SELECT id,status FROM t_fix_task ORDER BY id').all();
assert.equal(commands[0].status, 0);
assert.equal(commands[1].status, 5);
assert.equal(records[0].command_id, null);
assert(tasks.every(row => row.status === 3));
assert(records.every(row => row.status === 5));
fixDb.close();
console.log(JSON.stringify({node: process.version, digestResults, ackTimeoutCandidates: due,
  reconnectCandidates: pending, timeoutUpdates, configVsPackage: {tasks, commands, records}}, null, 2));
```

## 剩余验证

不把以上探针计为完整回归。REV-020 需真实丢 ACK 的跨语言联调；REV-023 需录制型 sender／文件夹具验证恢复连接；BKL-026 需按 14 类矩阵验证真实时序和双库并发。REV-021／022 仅做静态路径核查，禁止用真实群体信号或业务进程终止作为本机验证方式。
