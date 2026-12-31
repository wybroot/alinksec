# 110 · Webhook 业务回执校验、限流退避与失败可见性规范（BKL-037）

本功能经 PR #73 合入主线，需要 `V043` 迁移及对应服务端和前端。已发布的 v0.0.4 包迁移截至 `V036`。 [数据库迁移范围](03-数据库设计.md)

## 1. 解决的问题与设计契约

此前通用 Webhook 通知仅凭 HTTP 2xx 即丢弃响应体并标记 `delivered_at`，存在三处缺陷：

1. 钉钉（`errcode != 0`）、企业微信（`errcode != 0`）、飞书（`code != 0 && StatusCode != 0`）等常见群机器人在签名错误、关键字不匹配或频率超限时常返回 HTTP `200` + 非零错误码 JSON，此前被误判为投递成功。
2. 触发 HTTP `429` 或厂商限流错误码（如钉钉 `130101`、企业微信 `45009`、飞书 `11232`）时未按 `Retry-After` / 退避策略延迟重试。
3. 重试耗尽（`attempts >= 5`）或失败详情仅留在 `t_alert_notify_delivery` 数据库表中，管理员无法在控制台排查最终失败原因、发起人工重试或先确认测试接收方后验证通道回执。

## 2. 核心实现

### 2.1 数据库迁移（`V043__webhook_receipt_visibility.sql`）

- `t_notify_channel` 新增 `provider VARCHAR(24) NOT NULL DEFAULT 'generic'`，支持 `generic` / `dingtalk` / `wecom` / `feishu`。
- `t_alert_notify_delivery` 新增 `delivery_status`（`delivered` / `retrying` / `rate_limited` / `exhausted`）、`http_status`、`receipt_code`、`receipt_excerpt`，并建立 `(delivery_status, attempted_at)` 索引。

### 2.2 载荷适配、回执核验与退避策略

- [`WebhookReceiptVerifier.java`](../server/alinksec-service/src/main/java/com/alinksec/service/notify/WebhookReceiptVerifier.java)：
  - `feishu` 自动附带 `msg_type` + `content.text`，兼容已有 `msgtype` + `text.content` 合同。
  - 有界读取响应体（上限 `8192` 字节），脱敏截断（替换控制空白字符、屏蔽 `token`/`access_token`/`secret`/`sign` 等参数值，上限 `256` 字符）形成 `receipt_excerpt`。
  - 钉钉和企业微信要求 HTTP 2xx 及整数 `errcode=0`。飞书要求 HTTP 2xx，并检查整数 `code`，没有可用的 `code` 时检查 `StatusCode`，以 0 为成功。通用 Webhook 接受空响应体的 HTTP 2xx，也检查可识别的业务失败字段。
  - HTTP `429` 或已识别的业务限流进入 `rate_limited`。有效的 `Retry-After` 限定在 5 至 600 秒，缺省等待 120 秒。普通失败按 60、120、240 和 480 秒退避，第 5 次失败标记为 `exhausted`。

### 2.3 通道统计、人工重试与接收方确认测试发送

- [`NotifyChannelService.java`](../server/alinksec-service/src/main/java/com/alinksec/service/notify/NotifyChannelService.java) / [`NotifyService.java`](../server/alinksec-service/src/main/java/com/alinksec/service/notify/NotifyService.java)：通道列表附带四态投递统计与最近错误。
- [`NotifyChannelController.java`](../server/alinksec-gateway/src/main/java/com/alinksec/gateway/rest/NotifyChannelController.java) 和 [`NotifyDeliveryController.java`](../server/alinksec-gateway/src/main/java/com/alinksec/gateway/rest/NotifyDeliveryController.java) 对应的 `/api/notify` 接口仅限 `admin`。修改和测试操作纳入关键审计。
  - `GET /api/notify/deliveries` 按 `channelId`、`status`、`testId` 筛选投递与回执。默认每页 20 条，最多 100 条。`total` 对应筛选结果，`summary` 汇总全部投递。
  - `POST /api/notify/deliveries/{id}/retry` 仅针对所选未送达告警。通道须启用，已有有效租约时拒绝重试。事务内预留 30 秒并重置配额，审计提交后凭预留标识领取，沿用原 `Idempotency-Key`。其他通道仍按自身计划调度。
  - `POST /api/notify/channels/{id}/test` 要求 `recipientConfirmed === true`。先在同一事务写入 `TEST-...` 测试意图和关键审计。提交后发送一次，保存 HTTP 和业务回执。测试记录不参与自动重试和人工告警重试。
  - `GET /api/notify/deliveries/test/{testId}` 返回对应测试的通道、操作人及回执。也可在投递列表按测试编号查询。
- [系统管理](../web/src/views/System.vue)的「告警通道」会定位本次测试。浏览器丢失响应时自动重查该通道第一页，请按时间和操作人核对。点击「全部记录」清除筛选。

审计拒绝时不发起对应投递。审计「已受理」仅表示请求已提交。测试显示 `delivered` 表示通道按其类型接受投递，群内是否收到消息由接收方确认。明确拒绝记作 `rejected`，限流记作 `rate_limited`。连接中断、超时、缺少厂商要求的有效回执、回执保存失败或仅写入意图时保留 `pending_verification`。请与接收方核对，避免重复发送。 [复核记录](review/issues/REV-016.md#2026-12-31-关闭复核)

## 3. 验证与现场边界

- [`WebhookReceiptIntegrationTest`](../server/alinksec-bootstrap/src/test/java/com/alinksec/bootstrap/WebhookReceiptIntegrationTest.java) 使用本地 HTTP 测试接收端验证业务拒绝、429 `Retry-After`、5 次耗尽、查询与人工重试。SQLite 与 PostgreSQL 17 本地各 5 项通过，覆盖审计失败、活跃租约保护、按记录重试和回执不明。Chromium 模拟接口验证响应丢失、迟到响应和重查恢复。 [设计验收](review/DESIGN-ACCEPTANCE.md#关键审计与告警通知)
- 现场外网真实钉钉 / 企业微信 / 飞书机器人收信确认仍需在明确登记测试接收方后按第 27 项现场条件完成，暂记 `IN_PROGRESS`。
