# Agent 身份生命周期、换证吊销与密钥轮换契约（BKL-031）

更新日期：2026-12-31；适用版本：v0.0.4。对应待办：[BKL-031](85-设计目标覆盖与补齐总台账.md)。

## 1. 范围与现状

本文记录 `BKL-031` 补齐后的 Agent 身份注册、响应丢失重试、克隆主机隔离、证书序列号绑定、在线 CSR 换证、即时吊销、存量主机恢复，以及平台 CA / JWT 密钥平滑轮换契约。所有结论均以本仓库对应源码与验证范围为依据。

## 2. 注册防重放、响应丢失重试与克隆拒绝

- **强随机 Nonce**：Agent 端 [`identity.Nonce()`](../agent/internal/identity/identity.go) 使用 `crypto/rand` 生成 128 位 CSPRNG 随机后缀并与纳秒时间戳拼接；服务端 [`EnrollService`](../server/alinksec-service/src/main/java/com/alinksec/service/enroll/EnrollService.java) 强制要求 `nonce` 符合 `[A-Za-z0-9_.:-]{4,128}`，缺失或格式非法返回 `ErrorCode.ENROLL_NONCE_INVALID`（`20009`）且不消耗注册码名额。
- **响应丢失安全重试**：Agent 在发起 `Enroll` 前先将待确认 nonce 原子落盘到独立文件 `<workDir>/enroll.nonce`（[`state.go`](../agent/internal/comm/state.go)，并在 `Enroll` 成功且写完 `state.yml` 后删除该文件，避免未完成注册前提前生成无 `agent_id` 的 `state.yml`）。若服务端已签发但响应在网络中丢失，Agent 重试会携带完全相同的 `(enroll_token, machine_id, nonce)`；服务端在 `t_enroll_nonce` 核对 `finalized = FALSE`、`expires_at_ms > now`、`retry_count < 3`、`token_hash` 与 `machine_id` 一致、注册码仍未吊销/过期且目标主机仍处于 `STATUS_PENDING` 且未收到心跳时，不重复扣减 `t_enroll_token.used_count`，吊销上次丢失的证书序列号并签发新证书。
- **重放与克隆主机拦截**：一旦 Agent 使用签发证书连接主通道，[`AgentIdentityService.authorizeChannelCertificate`](../server/alinksec-service/src/main/java/com/alinksec/service/agent/AgentIdentityService.java) 立即将该主机未完成 nonce 标记为 `finalized = TRUE`，阻止任何后续重放。具有相同 `machine_id` 的克隆/重复主机（不同 nonce）在事务内抛出 `MACHINE_ALREADY_ENROLLED`（`20003`）并回滚，既拒绝重复接入也不浪费注册码名额。
- **注册码治理（脱敏查询与吊销）**：[`EnrollTokenService`](../server/alinksec-service/src/main/java/com/alinksec/service/enroll/EnrollTokenService.java) 与 [`HostsController`](../server/alinksec-gateway/src/main/java/com/alinksec/gateway/rest/HostsController.java) 提供 `GET /api/hosts/enroll-tokens`（仅返回 `tokenPrefix` 脱敏前缀，绝不暴露完整口令）和 `POST /api/hosts/enroll-tokens/{id}/revoke`（管理员关键审计）。

### 2.1 源码版新增注册码管理接口（REV-028）

仅管理员可操作。保留原列表接口，最近 200 条脱敏返回。沿用原 gRPC 协议的注册字段。V046 迁移新增安装凭证表和注册摘要索引。[V047](../deploy/migrations/V047__enrollment_host_group.sql) 增加可空的 `t_enroll_token.group_id` 外键，存量码保持未分组。普通码和临时单机安装创建接口均接受可选 JSON 字段 `groupId`，取现有主机组的正整数 ID。脱敏列表返回 `group_id` 与 `group_name`。安装凭证继承原码分组，仅首次新建主机时写入。重试、恢复和重连保留当前归属。

- `POST /api/hosts/enroll-token?maxUses=1&validDays=1` 可选 JSON 字段 `name` 最长 80 字符。默认 1 次、1 天，最大 10000 次、365 天。创建响应返回完整码。数据库仍使用原有的注册码字段，按敏感数据保护数据库和备份。
- `GET /api/hosts/enroll-tokens/page` 按编号倒序每次 50 条，以末行编号作为下一次的 `before`。传 `availableOnly=true` 仅返回可用普通码，排除恢复码、已吊销、过期和已用尽记录。
- `GET /api/hosts/enroll-tokens/{id}/agents?page=1` 以注册摘要关联已保存的注册记录，每页 20 条。返回注册时间及当前主机信息，缺少历史明细不推断归属。
- `POST /api/hosts/enroll-tokens/{id}/reveal` 仅允许管理员查看或复制当前有效的普通码。列表和历史接口保持脱敏，查看、签发和创建的响应均要求禁止缓存。
- `POST /api/hosts/enroll-tokens/{id}/install-ticket` 签发与原码同时到期的安装凭证。总次数为 1 时命令只能用一次，大于 1 时同一条命令可多次使用，即使剩余次数为 1 也保持可复用类型。安装命令不含原注册码，服务端只保存命令凭证摘要。注册时在同一事务内校验凭证、更新已使用标记、核销原码额度并写入主机身份。相同主机使用原命令和原 nonce 重试仍受凭证有效期、批次状态及原重试窗口限制。已使用的摘要用于关联主机，过期未使用的记录在下次签发时清理。
- `POST /api/hosts/enroll-tokens/quick-install` 在一个事务中创建 10 分钟、1 次的临时码和配套安装命令凭证，操作审计为 `enroll_quick_install`。
- 「系统管理 → 操作审计」按 `enroll_token_create`、`enroll_token_reveal`、`enroll_install_ticket` 或 `enroll_token_revoke` 查看创建、查看或复制、签发命令及吊销，目标编号为注册码记录 ID。吊销不会撤销主机证书。启动种子仅在注册码表为空时初始化。

### 2.2 主机分组接口

- `GET /api/hosts` 省略 `groupId` 查询全部，传 `0` 只看未分组，正整数按组查询。
- 管理员和操作员可调用 `PUT /api/hosts/groups/members`。请求体示例为 `{"groupId":3,"members":[{"agentId":"example-a","groupId":null},{"agentId":"example-b","groupId":2}]}`。顶层指定目标，成员逐一指定选中时的原组。未分组须显式传 `null`。一次 1 至 100 台，拒绝重复 ID。目标不存在、成员被禁用或删除、原归属不符时整批失败。成功返回处理数量，审计动作为 `host_group_move`。
- 主机详情保留 `PUT /api/hosts/{agentId}/group`。可用注册码或定时报表引用会阻止删除主机组，删除时解除失效码的绑定并移出组内主机。

## 3. 证书序列号绑定与主通道强校验

- **证书台账与迁移**：[`V042__agent_identity_lifecycle.sql`](../deploy/migrations/V042__agent_identity_lifecycle.sql) 新增 `t_enroll_nonce` 与 `t_agent_cert` 两张基础表，并为 `t_agent` 增加 `identity_contract`、`pending_cert_serial`、`cert_expires_at`、`cert_rotated_at`、`revoked_at`、`revoke_reason`。
- **序列号强校验**：[`AgentAuthInterceptor`](../server/alinksec-gateway/src/main/java/com/alinksec/gateway/rpc/AgentAuthInterceptor.java) 提取客户端 X.509 证书并调用 `checkValidity()`，同时把 `CN` 与小写十六进制序列号写入 gRPC Context；[`AgentChannelImpl`](../server/alinksec-gateway/src/main/java/com/alinksec/gateway/rpc/AgentChannelImpl.java) 在建流和每条上行 Report 中调用 `AgentIdentityService` 校验序列号必须匹配当前 `active` 或待晋升的 `pending_activation` 证书，且主机未禁用/未删除。即便证书由同一平台 CA 签发且 `CN=agent_id` 相同，只要序列号已淘汰或已吊销即以 `PERMISSION_DENIED` 拒绝。

## 4. 在线 CSR 换证、即时吊销与存量主机恢复

- **在线 CSR 换证（`identity_contract=1`）**：
  1. 管理员调用 `POST /api/hosts/{agentId}/cert/rotate`（仅 `admin`、阻断式关键审计 `agent_cert_rotate`），服务端校验 `identity_contract=1` 后下发 `CmdAgentControl.ROTATE_CERT`（携带 `rotation_id` 与 `dispatch_deadline_unix_ms`）。不支持该契约的旧 Agent 直接显式拒绝。
  2. Agent 在 [`comm.go`](../agent/internal/comm/comm.go) 本地生成新的 EC P-256 密钥对与 PKCS#10 CSR（私钥不出主机），经现有 mTLS 通道调用 `EnrollService.RenewCert`。
  3. 服务端 [`CertService.issueClientCertFromCsr`](../server/alinksec-service/src/main/java/com/alinksec/service/cert/CertService.java) 校验 CSR 签名与 EC P-256 公钥后，**强制重写 `CN=<agentId>` 与 `clientAuth` EKU** 签发新证书，写入 `pending_cert_serial` 与 `t_agent_cert(status='pending_activation')`。
  4. Agent 校验返回的叶子证书主体与新私钥匹配后，通过 `saveCertsAtomic` 原子替换磁盘 `client.crt` / `client.key` / `ca.crt`，持久化 `DONE` ACK 后主动重连。新证书首次建流时在服务端同一事务内原位晋升为 `active`，同时将旧序列号置为 `superseded`，旧证书立即失效。
- **即时吊销与审计原子性**：`POST /api/hosts/{agentId}/revoke`（关键审计 `agent_identity_revoke`）在同一数据库事务内将 `t_agent.status` 置为禁用（`3`）并吊销全部未终止证书记录，仅在事务提交后通过 [`ConnectionRegistry.kick`](../server/alinksec-gateway/src/main/java/com/alinksec/gateway/channel/ConnectionRegistry.java) 踢断活动流；若关键审计写入失败则整笔回滚且不断开活动流。
- **存量主机恢复**：管理员通过 `POST /api/hosts/{agentId}/re-enroll-token` 签发绑定 `target_agent_id` 的单次恢复码（`REENROLL-...`），运维在停止目标主机 Agent 服务后执行 `alinksec-agent re-enroll --token ... [--ca-file ...]`，在保留原 `agent_id` 与历史资产/告警关联的前提下替换本地证书并吊销旧证书、踢断旧流。

## 5. CA 与 JWT 密钥轮换契约

- **平台 CA 平滑轮换**：[`CertService`](../server/alinksec-service/src/main/java/com/alinksec/service/cert/CertService.java) 支持在 `certDir` 中配置可选只读过渡文件 `ca-prev.crt` 与 `ca-next.crt`（严格校验证书格式与 `BasicConstraints >= 0`），并在 [`GrpcServerLifecycle`](../server/alinksec-gateway/src/main/java/com/alinksec/gateway/server/GrpcServerLifecycle.java) 信任锚与向 Agent 下发的 `ca_cert` 捆绑包中同时包含活动 CA 与过渡 CA；集群模式下 [`ClusterRuntime`](../server/alinksec-service/src/main/java/com/alinksec/service/cluster/ClusterRuntime.java) 仅在这些可选文件存在时将其纳入配置指纹校验（不存在时不改变既有集群指纹）。
- **JWT 平滑轮换与全量撤销**：[`JwtSecretHolder`](../server/alinksec-gateway/src/main/java/com/alinksec/gateway/rest/JwtSecretHolder.java) 支持可选 `ALINKSEC_JWT_PREVIOUS_SECRET` 或 `jwt.secret.previous`（集群模式下强制 `>=32` 字符与私有权限校验）；[`JwtUtil.verifyAny`](../server/alinksec-common/src/main/java/com/alinksec/common/util/JwtUtil.java) 在过渡窗口内同时验签主密钥与旧密钥，而新令牌始终仅用当前主密钥签发。管理员可通过 `POST /api/auth/sessions/revoke-all`（关键审计 `jwt_sessions_revoke_all`）立即递增全部账号 `auth_version` 并清空 `t_user_session`，使全平台现有会话立即失效。

### 5.1 源码版的严格 X.509 校验

全新初始化的平台 CA 带有主体密钥标识（SKI）。HTTPS、gRPC 使用的服务器证书和通过注册或 CSR 换证签发的 Agent 证书都带有 SKI 和颁发机构密钥标识（AKI）。AKI 优先沿用活动 CA 的 SKI，旧 CA 缺少 SKI 时由其公钥派生。签发过程仍分别限定服务器和客户端用途。

**升级不会自动更换已有证书或私钥。** 旧叶证书缺少 AKI 时，严格校验可能返回错误 85。旧 CA 缺少 SKI 时，即使重新签发叶证书，也可能返回错误 86。出现任一错误时暂停严格客户端切换，保留原信任材料，在隔离环境验证 CA 过渡和叶证书轮换。不要删除证书目录或关闭校验。

在测试环境使用可信 CA 副本、对应的公开证书和实际接入域名核对。若按 IP 接入，将 `-verify_hostname` 换为 `-verify_ip` 并传入实际 IP。两条命令均应返回 `OK`，不需要私钥。

```sh
openssl verify -x509_strict -CAfile ca.crt -purpose sslserver -verify_hostname "$SERVER_DNS" server.crt
openssl verify -x509_strict -CAfile ca.crt -purpose sslclient client.crt
```

## 6. 明确不覆盖与非宣称边界

- 本契约定位为受信任 CA / 服务端下的用户态认证与生命周期管理；**不宣称**防御已取得目标主机 `root` / `Administrator` 权限并直接窃取内存或磁盘私钥的攻击者（与 [BKL-030](57-Agent配置防篡改与可信恢复.md) 威胁模型一致）。
- 不依赖外部在线 OCSP/CRL 基础设施；吊销与淘汰状态通过服务端中心化序列号绑定、即时踢流及流内每次 Report 核验实现。
- 跨机 HA 集群及真实多机长时轮换演练仍分别由 BKL-041／044／045 及远端 PostgreSQL CI 继续验证，不能仅凭本机 SQLite 集成测试宣称生产集群已完成演练。
