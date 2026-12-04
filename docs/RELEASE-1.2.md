# LyFlow 1.2.0 正式版

- 版本：**1.2.0 正式版**
- 基线：`main`（2026-12-04）
- 适用：Linux AMD64 / ARM64 服务端

## 本版重点

### 可观测性与健康检查

- 新增公开探针：
  - `GET /healthz`：纯 liveness
  - `GET /readyz`：PostgreSQL、Redis、ClickHouse、实时摄取流 pending/lag
  - `GET /metrics`：Prometheus 文本；`LYFLOW_METRICS_TOKEN` 可选保护
- `/api/v1/health` 增加 `dependencies`、`queues`、`capture`、`version`、
  `security_engine`；依赖异常时返回 `status=degraded`，Docker healthcheck
  仍保持 200，避免级联重启。
- 安全引擎健康优先读取其实时 `/health`，旧 `control:health` 快照不会
  阻塞 readiness。
- 前端 nginx 增加三个探针的反向代理，避免 SPA fallback 返回 index.html。

### 统一检索

- `/api/v1/unified/events/search` 改为查询 `threat_events`：
  - 默认最近 7 天，支持 `start_time` / `end_time`
  - `module`、`severity`、`status`、`query` 下推 SQL
  - keyset 游标 `(observed_at, event_uid)`，返回 `has_more` / `next_cursor`
  - `total` 使用同条件 `COUNT(*)`
- 支持 traffic/runtime/rasp/log 等 category；`xdr`/空表示全部。

### ClickHouse 性能与预算

- `traffic/sessions` 的 count 与分页查询并发执行。
- 查询预算：`max_execution_time=6`、`max_memory_usage=1GB`、
  `max_rows_to_read=2亿`。
- 保留 `ORDER BY session_uid` 作为 ReplacingMergeTree 去重键，新增时间投影
  `sessions_by_time (observed_at, session_uid)`，设置
  `deduplicate_merge_projection_mode='rebuild'`。
- 提供 `MaterializeTrafficSessionProjection(partition)` 供运维按分区回填；
  启动只添加投影元数据，不自动回填。

### 规则更新与安全

- 规则同步锚定 `Asia/Shanghai 02:00`，加 0–10 分钟 jitter；重启后 10 分钟内
  不触发全量同步。
- 每天/每源新鲜度独立计算，`catalog-%` 占位行不再伪装成新鲜同步。
- PT Research 源固定到可用的 GitHub 镜像。
- 规则激活增加 canary：`LYFLOW_RULE_CANARY_SECONDS` 默认 10s，读取安全引擎
  实时健康；fresh degraded 返回错误，由 lifecycle 恢复上一 manifest/runtime。
- 默认管理员口令 fail-closed：`DEFAULT_ADMIN_PASSWORD` 为空时新装/重置直接
  报错；安装器生成随机初始密码写入 `.env`。

## 验证

- `.125` 真机：
  - `/healthz`、`/readyz`、`/metrics`、`/api/v1/health` 均 200
  - 统一检索 `total=5504`，keyset 翻页无重叠
  - 冷 `traffic/sessions?limit=50` 1.14–1.32s（p99 < 2s）
  - PT Research 同步 137 条，canary 10s，engine reload 成功、restarts=0
- 测试：
  - `go test ./server/cmd ./server/analytics ./server/modules/auth ./pkg/...`
  - 新增探针、检索下推、ClickHouse 预算/投影、口令 fail-closed、
    canary 健康分类用例。

## 已知边界

- `traffic/sessions` p95 约 1.2s，未达到设计中的 <1s；当前按 p99 <2s 验收。
- 告警分诊与历史 Incident 清理属于业务数据决策，未在本版自动执行。
- 规则 canary 当前是单实例健康观察窗，不是多传感器流量灰度；多实例部署可扩展。
