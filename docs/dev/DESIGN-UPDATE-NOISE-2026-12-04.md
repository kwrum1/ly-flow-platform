# 规则持续更新与降噪设计（2026-12-04）

> 范围：只做设计，不改代码、不调规则、不关闭任何告警。
> 目标实例：`10.1.18.125`；代码基线：`main`（2026-12-04）。
> 本文回答两个问题：
> 1. 规则库怎样长期保持新鲜、可回滚、可验证；
> 2. 告警怎样在不丢真实攻击的前提下持续降噪。

---

## 0. 现状与问题（来自巡检和代码）

### 0.1 规则更新现状

- 调度器在进程启动 2 分钟后先跑一次，然后每 24 小时跑一次：
  `server/cmd/rule_platform.go:1157`。
- 全量同步串行执行，单次任务 20 分钟上限，单源 10 分钟上限：
  `server/cmd/rule_platform.go:1282`。
- 同步后立即 `StageLocal` + `ActivateWithManifestCommit`，没有 canary/dwell：
  `server/cmd/rule_platform.go:1367` 起。
- 已有 GitHub 镜像回退（jsdelivr、gitmirror、ghproxy）：
  `server/cmd/rule_platform.go:1852`。
- 已有不可变快照、生命周期审计、回滚入口，这是很好的基础。
- 新鲜度检查用的是“所有源里最新的一个 `synced_at`”：
  `server/cmd/rule_platform.go:1186`。

这带来三个实际问题：

1. **一个源新鲜会掩盖其他源过期。**
   巡检时 `ptresearch-attackdetection` 最新版本停在 2026-11-01，
   但 `rule_platform.freshness` 仍显示 `ok`，因为 ET/Sigma 当天同步过。
2. **重启会触发一次同步。**
   调度器从进程启动开始计时，`ly-server` 每次重启 2 分钟后都会跑全量同步；
   这会带来一次额外 CPU 峰值，也容易和夜间任务窗口叠加。
   `CPU budget exceeded` 的精确根因仍需时间线指标确认，不能直接假定就是规则同步。
3. **同步即生效，没有观察窗。**
   上游规则语法通过不代表运行时性能、误报率可接受；出问题时只能人工回滚。

### 0.2 告警现状

近 24 小时：474 条。

| 规则/来源 | 数量 | 判断 |
|---|---:|---|
| `[LY-FRP-009] FRP HTTP Proxy Basic Auth` | 362 | 真实代理滥用迹象，**不应当作噪声** |
| `[LY-CS-003] CobaltStrike DNS Beacon Long Subdomain` | 46 | CDN/隧道混合，需要分类 |
| `component.alert`（root SSH 登录） | 42 | 管理面噪声候选 |
| ET SCAN 等 | 约 20 | 主要为已知扫描器 `10.1.1.181` |

近 7 天：5,385 条，主体仍是 `10.1.1.181` 的 Web 探测。
这说明：**流量侧降噪已经有效，但“来源分类 + 聚合 + 反馈闭环”还没有产品化。**

当前降噪手段是分散的：

- 上游规则排除（`rules/ly-custom/*.rules`）
- Suricata threshold
- 服务端 `traffic_noise_policy`
- XDR suppression / dedup（`server/cmd/main.go`）
- Incident suppression

缺少统一口径、统一指标和“误报 → 抑制候选 → 复核 → 过期”的闭环。

---

## 1. 设计目标

### 1.1 规则新鲜度

| 指标 | 目标 |
|---|---|
| 可更新源 24h 内成功同步比例 | ≥ 95% |
| 单源过期但未被发现的比例 | 0 |
| 规则同步引起的检测空窗 | 0 |
| 坏规则进入生产 | 0（必须经过 canary） |
| 回滚时间 | < 5 分钟 |
| 上游不可达时的行为 | 明确标记 `upstream_unavailable`，不伪装成 fresh |

### 1.2 降噪

| 指标 | 目标 |
|---|---|
| 24h 告警量 | 先从 474 降到 250–300，不牺牲真实攻击 |
| Top1 规则占比 | < 40%（当前 FRP 占 76%，但它是真实事件，先保留） |
| 误报率（人工分诊样本） | < 10% |
| 抑制命中可解释率 | 100%（每条抑制有 owner、原因、过期时间） |
| 已知扫描器 Incident 重复率 | 同源同时间窗合并，重复 Incident 下降 80% |

> 注意：降噪不是“把告警关掉”。FRP、DNS 隧道、真实横向移动必须保留证据。

---

## 2. 规则持续更新架构

### 2.1 目标链路

```mermaid
flowchart LR
  A[Source Registry<br/>源/镜像/许可证/周期] --> B[Fetcher<br/>ETag/超时/重试/镜像竞速]
  B --> C[Normalizer<br/>格式/编码/版本]
  C --> D[Validator<br/>语法/SID/重复/性能/许可证]
  D --> E[Compiler<br/>按引擎生成运行时包]
  E --> F[Immutable Snapshot<br/>sha256 + 审计]
  F --> G[Canary<br/>单传感器/10–30min]
  G -->|通过| H[Active Bundle]
  G -->|失败| I[Auto Rollback<br/>last known good]
  F --> J[Freshness DB]
  H --> K[Metrics / Audit / UI]
```

### 2.2 Source Registry

每个源必须有完整元数据，不能只靠 URL 和 24h 全局定时：

| 字段 | 示例 | 作用 |
|---|---|---|
| `source_id` | `et-open-connector` | 稳定标识 |
| `kind` | `upstream` / `local` / `bundled` / `restricted` | 决定是否参与自动更新 |
| `engine` | `suricata` / `lyprobe` / `sigma` / `rasp` | 编译目标 |
| `cadence` | `24h` / `6h` / `on-change` | 单源更新周期 |
| `freshness_budget` | `36h` | 超过即 stale |
| `criticality` | `critical` / `normal` / `optional` | 决定告警级别 |
| `mirrors` | GitHub/CDN/内网镜像 | 失败回退 |
| `license` | `open` / `restricted` | 发布边界 |
| `owner` | `security-content` | 出问题找谁 |
| `last_success_at` | 时间 | 单源新鲜度 |

**关键改动：新鲜度按源计算，不再用 `max(synced_at)`。**

状态机：

```text
fresh -> due -> syncing -> fresh
                    |-> failed -> retry(backoff) -> stale
                    |-> upstream_unavailable
                    |-> disabled
```

### 2.3 Fetcher

- 超时：连接 5s，总请求 60s；单源总预算 10min。
- 重试：3 次，指数退避 + jitter；404/403 不重试，标记 `upstream_unavailable`。
- 条件请求：`ETag` / `If-Modified-Since`，减少上游压力。
- 镜像：主站 + 镜像并发探测，先到先得；记录每个 endpoint 的成功率/延迟。
- 安全：域名 allowlist、最大 64MiB、gzip/tar 解压上限、sha256、TLS 校验。
- 断网：使用最近一次成功快照，标记 `stale`，绝不删除当前可用规则。

### 2.4 Validator（生产前门禁）

按顺序执行，失败即拒绝：

1. 许可证/来源边界检查（restricted 源不得进入公开包）。
2. 解析器版本固定，记录 parser version。
3. 规则语法、SID 唯一性、重复规则、冲突规则。
4. 必填字段/端口/方向完整性。
5. 运行时编译校验（`compileDetectionRule`）。
6. 性能预算：单条规则/单源规则数/正则复杂度上限。
7. 重叠检查：与现有规则重复度，超过阈值要人工确认。
8. 合成流量回归：SQLi、XSS、路径穿越、WebShell、扫描、DNS 隧道各至少 1 条。
9. 误报基線：对最近 24h 真实流量回放，命中量突增 > 3σ 则告警。

### 2.5 Canary 与发布

- 先发布到 canary 组：1 个传感器 / 1 个 agent 组。
- 观察 10–30 分钟：
  - 规则加载失败 = 0
  - 引擎重启 = 0
  - 告警率相对基线 ±30% 以内
  - p99 规则匹配延迟不高于基线 20%
- 通过后按 10% → 50% → 100% 分批推进；每批间隔 ≥ 5 分钟。
- 失败自动回滚到 `last known good`，并保留失败快照用于审计。
- 高风险源（restricted、影响面大的源）默认人工确认后才 promote。

### 2.6 调度策略

- 使用 **墙钟 cron**，不再使用“进程启动后 2 分钟”。
- 默认窗口：`02:00 Asia/Shanghai`，加 ±10 分钟 jitter。
- 单源周期独立：ET/Sigma/CRS/Falco/Stamus 24h；critical 源可 6h。
- 最大并发 2 个源；同一源串行；任务运行中不重复启动。
- 进程启动后 10 分钟内不跑全量同步，避免重启风暴。
- 同步任务放到独立 worker/进程，不占用 API 进程的 CPU 和连接池。
- 同步前后各留 5 分钟“安静窗口”，不与夜间编译/备份重叠。

### 2.7 新鲜度 SLO

| 源类型 | 周期 | fresh | stale | 处理 |
|---|---|---|---|---|
| ET / Sigma / CRS / Falco / Stamus | 24h | < 30h | > 48h | stale 告警 |
| PT Research | 24h | < 30h | > 48h | 上游 404 时标 `upstream_unavailable` |
| 本地/自建 | on-change | 变更即生效 | — | 不参与 24h 新鲜度 |
| restricted | 手动 | 按合同 | — | 不显示为“过期” |

UI 必须显示：

- 每个源的 `last_success_at`、`age`、`status`
- 最近一次失败原因、endpoint、重试次数
- 当前 active bundle 的版本、规则数、发布时间
- “可回滚快照”列表

---

## 3. 降噪设计

### 3.1 分层模型

```text
L0 上游规则     排除确认的 CDN/厂商/已知无害基础设施
L1 规则质量     特异性、重复、阈值、性能、重叠
L2 引擎          per-rule threshold / aggregate
L3 平台          归一化、去重、聚合、资产上下文、严重度
L4 Incident      关联、抑制、状态机、已知扫描器策略
L5 反馈闭环      分诊结果 -> 误报候选 -> 复核 -> 规则/抑制 -> 过期
```

### 3.2 L0：上游排除

只允许排除“可证明无害”的：

- CDN/SDK/云厂商域名
- 已知升级/补丁流量
- 已确认的管理面健康检查

每个排除必须带：

- `rule_id`
- `match`
- `reason`
- `owner`
- `expires_at`（默认 90 天）
- `evidence`（告警样本/域名解析/资产归属）

**不允许**用“这条太多”作为排除理由。

### 3.3 L1：规则质量门禁

在规则进入 bundle 前做：

- SID 唯一、语法合法、端口/方向完整
- 正则复杂度上限（避免灾难性回溯）
- 与现有规则重叠度检查
- 合成流量必须命中；benign 流量不能命中
- 单源规则数/单规则命中率纳入评分

### 3.4 L2：引擎侧

- 对扫描、暴力破解、DNS 隧道等“高频低价值”规则使用 `threshold`：
  - 同源同规则 1 条/小时（保留首条 + 计数）
  - 扫描器按源聚合，不按目标爆炸
- 对高价值规则不做阈值（WebShell、RCE、横向移动、FRP 代理滥用）。
- 阈值配置进入版本控制，不能只存在容器里。

### 3.5 L3：平台侧聚合

统一聚合键：

```text
(category, rule_id, src_ip, dst_ip, victim_agent, 1h_bucket)
```

聚合结果保留：

- `occurrence_count`
- `first_seen` / `last_seen`
- 代表性样本（最多 3 条）
- 原始 evidence 引用
- 受影响 agent/asset

原则：

- **原始事件不删除**，只做查询时聚合/展示聚合。
- 同一扫描器对多个目标的告警，列表按“源 + 规则 + 时间窗”聚合；
  详情里再展开目标。
- 对已知扫描器 `10.1.1.181`：保留告警，Incident 按扫描器/时间窗合并，
  不按每个目标生成一条。

### 3.6 L4：Incident 抑制

- 抑制必须绑定 scope：`rule` / `src` / `dst` / `agent` / `domain`。
- 默认 TTL 7 天，最长 90 天；到期自动失效。
- 必须有 owner、原因、证据链接。
- 抑制只影响“是否生成新 Incident / 是否通知”，不影响原始告警入库。
- 已抑制的 Incident 仍可在“全部事件”里检索。

### 3.7 L5：反馈闭环

```mermaid
flowchart LR
  A[分诊：误报] --> B[误报候选队列]
  B --> C{复核}
  C -->|规则问题| D[规则 patch]
  C -->|环境问题| E[抑制/白名单]
  C -->|真实攻击| F[保留并升级]
  D --> G[Canary]
  E --> G
  G --> H[生效 + 到期复审]
```

关键指标：

- `false_positive_rate`（按分诊样本）
- `suppression_hit_rate`
- `alerts_per_1k_sessions`
- `top_noise_rule_share`
- `rule_yield`（命中后确认为真实的比率）
- `mttr`（从告警到闭环）

### 3.8 本轮巡检对应的具体策略

| 现象 | 建议 | 是否抑制 |
|---|---|---|
| FRP 362 条/24h，外网访问 `10.3.10.17:8066` | 确认资产归属；若为开放代理，封禁/下线 | **不抑制**，这是真实风险 |
| DNS Beacon 46 条，`qrstuvwxyzab.com` 等 | 建立 CDN/运营商域名白名单（带过期）；DGA/随机标签保留 | 仅对确认 CDN 抑制 |
| root SSH `privilege-use` 42 条 | 对平台管理源做“同 agent 每小时 1 条 + 计数” | 可聚合，不删除 |
| `10.1.1.181` 扫描告警 | 保留告警；Incident 按扫描器/时间窗合并 | 不抑制告警 |
| `ptresearch` 过期 | 标记 `upstream_unavailable`，显示在规则中心 | 不影响其他源 |

---

## 4. 数据模型与可观测性

### 4.1 新增/扩展表（设计，不实施）

```sql
-- 源级状态
rule_source_health (
  source_id, status, last_success_at, last_attempt_at,
  last_error, consecutive_failures, endpoint, latency_ms,
  freshness_budget_seconds, updated_at
)

-- 发布批次
rule_rollout (
  id, source_id, version, digest, stage,
  canary_started_at, promoted_at, rolled_back_at,
  baseline_alert_rate, observed_alert_rate, result
)

-- 降噪指标
noise_metric_daily (
  day, rule_id, alerts, suppressed, incidents,
  false_positive, true_positive, top_src, top_dst
)
```

### 4.2 指标

- `lyflow_rule_source_age_seconds{source_id}`
- `lyflow_rule_source_last_success_timestamp{source_id}`
- `lyflow_rule_sync_duration_seconds{source_id}`
- `lyflow_rule_sync_failures_total{source_id,reason}`
- `lyflow_rule_bundle_active{source_id,version}`
- `lyflow_rule_rollout_stage{source_id,stage}`
- `lyflow_alerts_total{rule_id,severity,engine}`
- `lyflow_alerts_suppressed_total{reason}`
- `lyflow_false_positive_total{rule_id}`
- `lyflow_alerts_per_1k_sessions`

### 4.3 告警

- 源 stale > 2× 周期：warning
- 源连续失败 ≥ 3 次：critical
- 同步后 30 分钟告警率 > 基线 3σ：warning
- canary 规则加载失败/引擎重启：critical + 自动回滚
- 抑制过期前 7 天：提醒 owner

---

## 5. 实施路线

| 阶段 | 周期 | 内容 | 验收 |
|---|---|---|---|
| P0 | 1 周 | 源级新鲜度、镜像健康、指标、UI 展示 | 能指出每个源的真实年龄 |
| P1 | 2 周 | 墙钟调度 + jitter、单源周期、启动后不同步、独立 worker | 重启不再触发全量同步 |
| P2 | 2 周 | Validator + canary + 自动回滚 | 坏规则不进入 100% |
| P3 | 2 周 | 聚合/抑制/反馈闭环 + 指标 | 24h 告警降到 250–300，FP < 10% |
| P4 | 持续 | 规则评分、自动建议（人工确认后生效） | 每月复盘 |

### 回滚策略

- 规则：回滚 active manifest 到上一版本，保留失败快照。
- 调度：关闭自动同步，保留手动同步入口。
- 降噪：抑制/白名单全部带 TTL，可一键失效。
- 数据：不删除原始事件；聚合只在读路径。

---

## 6. 验收清单

- [ ] 每个源都有独立 `last_success_at` 和 `status`
- [ ] 一个源过期不会因为其他源新鲜而显示 `ok`
- [ ] `ly-server` 重启后 10 分钟内不触发全量同步
- [ ] 同步任务不阻塞 API p95
- [ ] 坏规则在 canary 被拦截并自动回滚
- [ ] 规则回滚 < 5 分钟
- [ ] 24h 告警量达到目标，且真实攻击样本 0 丢失
- [ ] 每条抑制有 owner、原因、过期时间
- [ ] 已知扫描器 Incident 不再按目标爆炸
- [ ] 规则中心能看到每个源的真实年龄和失败原因
