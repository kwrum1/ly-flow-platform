# 可靠性与性能架构设计（2026-12-04）

> 范围：只做设计，不改代码、不动生产配置。
> 重点：异常重启、异常工作、卡慢。
> 代码基线：`main`（2026-12-04）；实例：`10.1.18.125`。

---

## 0. 目标与 SLO

| 指标 | 目标 | 当前 |
|---|---|---|
| 核心 API 可用性 | 99.9% / 月 | 巡检未见 5xx，但缺 SLO 统计 |
| 列表 API p95 | < 1s | `traffic/threats` 1.4–2.7s |
| 列表 API p99 | < 2s | 未统计 |
| 告警入库延迟 | < 60s | 正常 |
| 检测空窗 | < 1min / 月 | 夜间引擎重启有分钟级空窗 |
| 异常重启后恢复 | < 2min | 依赖 Redis/规则加载 |
| 重启风暴 | 0 次 / 月 | 近 7 天安全引擎 14 次停止 |
| 查询超时/慢查询 | 0 未治理 | CH 仍有全表排序风险 |

原则：

1. **先区分“进程活着”和“业务可用”**。
2. **依赖故障降级，不要级联重启。**
3. **资源预算用“让出/暂停/降载”，不要用“退出进程”。**
4. **所有异步任务可重入、可 checkpoint、可重放。**
5. **默认有指标、有原因码、有回滚。**

---

## 1. 当前巡检证据

| 现象 | 证据 |
|---|---|
| 安全引擎夜间重启 | 近 7 天 5 次 `runtime CPU budget exceeded`，集中在 04:14 CST 前后 |
| Redis 抖动导致重启 | 近 7 天 9 次 `redis unavailable` / `LOADING` / DNS |
| 重启计数器 | `ly-security-engine` 累计 24 次重启 |
| 规则同步触发 | 调度器在进程启动后 2 分钟跑一次，之后 24h；今天 09:27 刚跑过 |
| 健康检查偏弱 | `/api/v1/health` 只反映 XDR，不检查 DB/Redis/CH/队列 |
| 无 Prometheus 指标 | 只有 `/api/v1/debug/components` |
| 启动阻塞 | schema、`syncLiveRules`、auth 初始化都在监听前 |
| 检索不完整 | `unifiedSearchHandler` 先取 `offset+limit+200` 再在 Go 过滤 |
| CH 排序键 | `ORDER BY session_uid`，日增约 172 万会话 |
| 保留策略 | 已改为分批删除，但仍需观察长事务 |
| 默认口令 | `DEFAULT_ADMIN_PASSWORD` 为空时回退 `password` |
| 依赖编排 | `restart: unless-stopped`，依赖重启会级联影响安全引擎 |

---

## 2. 故障分类

### 2.1 异常重启

| 类型 | 例子 | 正确处理 |
|---|---|---|
| 依赖瞬断 | Redis/Postgres/ClickHouse 重启、DNS 失败 | 重试 + 退避 + 降级，不退出 |
| 资源预算 | CPU budget、memory budget | 让出/暂停/降载，不退出 |
| 数据/规则损坏 | bundle 校验失败、state 损坏 | fail fast，加载 last known good，隔离坏数据 |
| 代码 bug | panic、data race | 捕获堆栈，重启 + 退避，限频 |
| 配置错误 | 缺 secret、非法 URL | 启动即失败，给出可操作错误 |
| 外部 kill | OOM、节点重启 | 幂等恢复，checkpoint 续跑 |

### 2.2 异常工作

| 类型 | 例子 | 检测 |
|---|---|---|
| 入库停滞 | EVE offset 不动、队列积压 | offset lag、pending、dead letter |
| 任务卡死 | 规则同步 running 不结束、Incident worker 不推进 | 心跳、阶段超时 |
| 重复/乱序 | 同一事件多次入库 | UID、版本、去重键 |
| 数据空洞 | 传感器停了但 UI 显示 healthy | capture health、last_packet_age |
| 时钟异常 | 时间戳漂移 | clock skew 指标 |
| 规则未生效 | bundle 版本旧、engine reload 失败 | active manifest、reload audit |

### 2.3 卡慢

| 类型 | 例子 | 治理 |
|---|---|---|
| 全表扫描 | CH `ORDER BY session_uid`、PG `COUNT(*)` | 时间窗 + 排序键 + 预聚合 |
| 大结果集 | 列表一次取太多 | keyset + limit + 字段裁剪 |
| 锁/长事务 | 保留删除、迁移 | 分批 + 独立超时 |
| Redis 阻塞 | 大 key、阻塞命令 | 禁用阻塞命令、拆分 key |
| 规则匹配慢 | 复杂正则、规则数多 | 预编译、索引、预算 |
| 启动慢 | 迁移、建索引、预热 | 后台化 + readiness |
| 磁盘满 | EVE/日志/镜像 | TTL、轮转、水位告警 |

---

## 3. 目标架构

### 3.1 进程与职责

```text
                    ┌────────────────────────────┐
Agents/Sensors ───▶ │ ingest gateway             │
                    │ 认证/限流/校验/落 spool     │
                    └─────────────┬──────────────┘
                                  │ Redis Streams / spool
                    ┌─────────────▼──────────────┐
                    │ stream workers             │
                    │ traffic/runtime/rasp/log    │
                    │ 幂等/重试/死信/checkpoint    │
                    └───────┬───────────┬────────┘
                            │           │
                    ┌───────▼───┐  ┌────▼────────┐
                    │ ClickHouse│  │ PostgreSQL  │
                    │ 会话/事件  │  │ 状态/规则/事件│
                    └───────────┘  └─────────────┘
                            │
                    ┌───────▼────────────────────┐
                    │ query API / control plane  │
                    │ 时间窗/keyset/预算/熔断     │
                    └────────────────────────────┘
```

### 3.2 进程隔离建议

不要一开始拆微服务；先做“模块化单体 + 关键 worker 独立进程”：

| 组件 | 现在 | 建议 |
|---|---|---|
| `ly-server` API | 单进程 1.1 万行 main.go | 保留，但把长任务移出 |
| EVE ingest | goroutine | 独立 worker 进程/容器 |
| 规则同步 | goroutine | 独立 worker，避免占用 API |
| Incident worker | goroutine | 独立 worker，可独立重启 |
| security-engine | 已独立 | 保留，改预算让出 |
| query | `ly-server` 内 | 先拆包，后续可独立 |

这样任何一个 worker 卡死/重启，不会把 API 一起带走。

---

## 4. 异常重启治理

### 4.1 错误分类与策略

```text
transient dependency  -> retry(backoff+jitter), health=degraded, no exit
resource budget       -> yield/checkpoint, health=degraded, no exit
data/invariant        -> fail fast, load last known good, quarantine
panic/bug             -> restart with backoff, capture stack, budget
config/secret         -> fail fast at startup, actionable error
```

### 4.2 Supervisor 状态机

```text
starting -> running -> degraded -> draining -> backoff -> running
                              └-> failed (manual/alert)
```

规则：

- 1 分钟内最多重启 3 次；之后指数退避 1s/2s/4s/8s/16s。
- 1 小时内 5 次重启：停止热重启，保持 degraded，发 critical 告警。
- 每次重启记录：原因、退出码、最后成功 checkpoint、bundle 版本。
- 重启前先停止 intake、drain 队列、checkpoint、释放锁。
- 重启后先 readiness 通过再接收流量。

### 4.3 资源预算改为“协作式”

当前问题：

- `consumeOnce` 只在每个 stream reclaim 之后检查预算；
- 一次 reclaim 可能处理很多批，超过 1s 就返回 `ErrRuntimeCPUBudget`；
- supervisor 把它当成致命错误，重启进程；
- 重启后又有 pending，形成循环。

设计：

1. **按批检查**：每处理 N 条/每批 reclaim 后检查预算。
2. **预算用尽时让出**：保存 offset/checkpoint，返回主循环，下一 tick 继续。
3. **不返回 fatal error**：预算不是故障，是节流信号。
4. **reclaim 有上限**：每次最多 M 批或 T 时间，剩余留给下一轮。
5. **优先级**：alert 流优先于 session/flow 流；避免 session 积压拖住 alert。
6. **自适应批量**：根据 p99 处理时间调整 read count。
7. **降载**：队列超过阈值时，先丢弃低价值 session（可配置），保留 alert。
8. **告警**：连续 3 个周期预算用尽 -> degraded，不重启。

### 4.4 依赖故障

| 依赖 | 故障时 | 恢复 |
|---|---|---|
| Redis | 本地 spool 落盘；读路径降级到 PG/CH；health degraded | 重连后重放 spool |
| PostgreSQL | 写 spool；查询返回最近缓存/明确错误；health degraded | 重连后重试 |
| ClickHouse | 读降级到 PG/Redis tail；写缓冲 | 重连后补写 |
| 磁盘满 | 停止低优先级写入；保留告警；只读模式 | 清理后恢复 |
| DNS | 使用缓存/静态地址；指数退避 | 恢复后重试 |

要求：

- 所有外部调用有超时（connect/read/total）。
- 重试有上限和 jitter。
- 熔断器按依赖/操作粒度，半开探测。
- 不允许在请求路径上无限重试。
- 依赖重启不应导致业务进程退出。

### 4.5 Docker/Compose

- `restart: unless-stopped` 保留，但增加应用层退避（避免 1 秒重启循环）。
- 关键服务加 `stop_grace_period`、`healthcheck`、`start_period`。
- 依赖使用 `condition: service_healthy`，但不要在依赖重启时强制重建所有下游。
- 对安全引擎单独设置 CPU/内存 limit，避免被其他容器挤爆。
- 给 `ly-server`、`security-engine` 设置 `GOMEMLIMIT`，减少 OOM。
- 日志 json-file 轮转已存在，补充磁盘水位监控。

---

## 5. 异常工作治理

### 5.1 心跳与阶段超时

每个 worker 暴露：

- `last_tick_at`
- `last_success_at`
- `current_stage`
- `stage_started_at`
- `queue_depth`
- `checkpoint`
- `last_error`

规则：

- 阶段超过预算 -> 标记 `stuck`，记录堆栈/当前对象，不直接杀进程。
- 连续 3 个周期 stuck -> 重启该 worker（不是整个 API）。
- 任务有幂等键，重启后可安全重跑。

### 5.2 入库 checkpoint

- EVE：已有 state + dead letter + 原子写，保留。
- 其他 stream：统一 `consumer group + pending + ack + checkpoint`。
- 失败行进死信，不阻塞后续；死信有重试和告警。
- 每个 stream 独立 lag 指标。
- 禁止“处理完整批才 ack”导致大批重放；按小批 ack。

### 5.3 幂等与去重

- 事件 UID 由 `stream + message_id` 派生。
- 写入使用 upsert / ReplacingMergeTree(version)。
- 重复事件不重复计数。
- 聚合键稳定，避免重启后聚合漂移。

### 5.4 健康检查分层

| 端点 | 用途 | 内容 |
|---|---|---|
| `/healthz` | liveness | 进程是否活着，不查依赖 |
| `/readyz` | readiness | DB/Redis/CH、迁移、bundle、队列 |
| `/api/v1/health` | 业务健康 | 现有 + 依赖摘要 + 原因码 |
| `/api/v1/debug/components` | 诊断 | 组件级细节 |
| `/metrics` | 监控 | Prometheus |

`/api/v1/health` 不能永远返回 healthy；至少包含：

- `postgres: ok/degraded/error`
- `redis: ok/degraded/error`
- `clickhouse: ok/degraded/error`
- `ingest: lag_seconds, pending, dead_letters`
- `rules: active_version, age`
- `security_engine: status, restarts, reason`
- `capture: state, reason`

---

## 6. 启动与卡慢治理

### 6.1 启动

当前 `main()` 在监听前做：

- schema 初始化
- `syncLiveRules`
- auth schema + default admin
- 各种 worker 启动

设计：

1. 先启动 HTTP listener，`/healthz` 立即可用。
2. 迁移/建表/规则同步放后台，`/readyz` 在完成前返回 503。
3. 禁止在启动路径重建大索引；用迁移脚本/后台任务。
4. 规则加载失败时用 last known good，不阻塞启动。
5. 启动预算 60s；超时输出“卡在哪一步”，不要静默。
6. 启动后 10 分钟内不跑全量规则同步。

### 6.2 查询

- 所有列表默认时间窗（已有 7 天）。
- 过滤下推到 SQL/CH：
  - module/severity/status/query -> WHERE
  - 分页 -> keyset `(observed_at, id)`
  - total -> 单独 count 或近似 count，禁止无界 `COUNT(*)`
- `unifiedSearchHandler` 不再“取 200 条再过滤”。
- CH：
  - `ORDER BY (observed_at, session_uid)` 或按小时分区排序键
  - 为 Top 查询建 projection/materialized view
  - 查询设置 `max_execution_time`、`max_memory_usage`、`max_rows_to_read`
  - 禁止无时间窗的大表扫描
- PG：
  - 大表按时间分区/分批删除
  - 避免前导通配符 `%foo`
  - 语句超时 + 连接池上限
- API：
  - 每路由超时（读 5s，重查询 10s）
  - 并发限制 + 429 降载
  - 响应大小上限

### 6.3 缓存

- 总览/统计短 TTL 缓存（15–60s），防击穿。
- 规则/bundle 元数据缓存，失效由事件驱动。
- 不使用 Redis 大 key；列表分页缓存按 key 拆分。
- 缓存不可作为唯一数据源；miss 时回源。

---

## 7. 可观测性

### 7.1 指标

进程/HTTP：

- `lyflow_http_requests_total{route,status}`
- `lyflow_http_request_duration_seconds{route}`（直方图）
- `lyflow_http_in_flight`
- `lyflow_process_resident_memory_bytes`
- `lyflow_process_cpu_seconds_total`
- `lyflow_goroutines`

数据面：

- `lyflow_ingest_received_total{stream}`
- `lyflow_ingest_lag_seconds{stream}`
- `lyflow_ingest_pending{stream}`
- `lyflow_ingest_deadletter_total{stream,reason}`
- `lyflow_eve_offset_lag_bytes`
- `lyflow_clickhouse_insert_duration_seconds`
- `lyflow_postgres_write_duration_seconds`

检测/规则：

- `lyflow_security_engine_restarts_total{reason}`
- `lyflow_security_engine_cpu_budget_exceeded_total`
- `lyflow_rule_reload_duration_seconds`
- `lyflow_rule_bundle_age_seconds`
- `lyflow_rule_source_age_seconds{source}`

系统：

- `lyflow_disk_free_bytes`
- `lyflow_disk_usage_ratio`
- `lyflow_container_restarts_total{service}`

### 7.2 告警

| 告警 | 条件 | 级别 |
|---|---|---|
| API p95 超 SLO | 5 分钟 > 1s | warning |
| API 5xx | 5 分钟 > 1% | critical |
| 入库 lag | > 60s 持续 5 分钟 | critical |
| dead letter 增长 | 5 分钟 > 10 | warning |
| 安全引擎重启 | 1 小时 > 3 次 | critical |
| 规则源 stale | > 2× 周期 | warning |
| 磁盘 | > 85% | warning；> 95% critical |
| 依赖不可用 | 连续 3 次健康检查失败 | critical |

### 7.3 日志/追踪

- 结构化 JSON，带 `request_id`、`stream`、`message_id`、`agent_id`。
- 不打印密码/token/原始凭据。
- 关键路径加 OpenTelemetry span：ingest -> worker -> DB -> API。
- 错误日志必须带原因码和下一步建议。

---

## 8. 测试与验收

### 8.1 故障注入矩阵

| 场景 | 期望 |
|---|---|
| Redis 重启 | 引擎不退出；spool 落盘；恢复后重放 |
| Postgres 5s 抖动 | 入库重试；不丢行；dead letter 不增长 |
| ClickHouse 超时 | 查询降级；API 返回明确错误；不 500 雪崩 |
| 规则包损坏 | 加载失败；回滚 last known good；告警 |
| 进程 kill -9 | 重启后 checkpoint 续跑；无重复计数 |
| 磁盘 95% | 降载/只读；告警；不丢已有数据 |
| 高 EPS 压测 | 队列有界；优先 alert；p99 可控 |
| 时钟漂移 | 标记 clock_skewed；不静默 |
| 规则同步卡住 | 任务超时；下次可重入；不阻塞 API |

### 8.2 验收

- 7 天稳定性：0 非预期重启，0 数据丢失。
- 24h soak：p95/p99 达标，内存无持续增长。
- 重启演练：安全引擎/服务器/Redis 各一次，恢复 < 2min。
- 故障注入全部通过。
- 监控面板可回答：
  - 哪个源过期？
  - 哪个队列积压？
  - 哪个接口慢？
  - 为什么重启？
  - 当前 bundle 是什么版本？

---

## 9. 实施路线

| 阶段 | 周期 | 内容 | 风险 |
|---|---|---|---|
| P0 | 1 周 | `/healthz` `/readyz` `/metrics`、重启原因码、SLO 面板 | 低 |
| P1 | 2 周 | 安全引擎预算让出、reclaim 上限、退避、依赖降级 | 中 |
| P2 | 2 周 | 启动解耦、规则同步 worker、调度 jitter | 中 |
| P3 | 3 周 | 查询下推/keyset、CH 排序键/预聚合、超时/降载 | 中高 |
| P4 | 2 周 | 故障注入、soak、自动回滚 | 中 |

### 快速收益（不改大架构）

1. `/api/v1/health` 增加 DB/Redis/CH/队列/重启摘要。
2. 安全引擎 CPU budget 改为让出，不退出。
3. reclaim 加时间/批次上限。
4. 规则调度改为墙钟 + jitter，启动后 10 分钟不同步。
5. `unifiedSearchHandler` 至少加时间窗和明确 total 语义。
6. CH 查询加 `max_execution_time` / `max_rows_to_read`。
7. 默认口令改为 fail-closed。
8. 给安全引擎加 `GOMEMLIMIT` 和独立资源限制。

---

## 10. 结论

当前系统主链是健康的，问题集中在三类：

1. **预算/依赖错误被当成致命错误**，导致安全引擎重启；
2. **同步/启动/查询缺少隔离和预算**，导致夜间 CPU 峰值和慢查询；
3. **健康检查只回答“进程活着”**，没有回答“业务是否可用”。

建议先做 P0/P1：健康分层、指标、预算让出、依赖降级。
这四项不需要大改架构，但能直接消除“异常重启”和“卡慢”的主要来源。
