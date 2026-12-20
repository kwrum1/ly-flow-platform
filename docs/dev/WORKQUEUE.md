# LyFlow 工作队列

> 顺序：M0 → M1 → M2 → M3 → M4。  
> 状态：`TODO` / `IN_PROGRESS` / `BLOCKED` / `REVIEW` / `DONE` / `CANCELLED`。  
> 一次只做一个 Task；完成后立即取下一个未阻塞 Task。

## M0：基础与契约

| ID | 任务 | 状态 | 依赖 | Gate |
|---|---|---|---|---|
| T0.0 | 环境接入与基线 | DONE | — | — |
| T0.1 | 建立开发规范与进度文件 | DONE | T0.0 | — |
| T0.2 | Feature flags 与配置 | DONE | T0.1 | — |
| T0.3 | Event v2 契约 | DONE | T0.1 | — |
| T0.4 | 证据模型与存储 schema | DONE | T0.3 | — |
| T0.5 | CI/测试脚本与许可检查 | DONE | T0.2 | G1 |

> Gate G1：`READY_FOR_REVIEW`。Event v2、证据 schema、许可/密钥/私有边界检查已完成；等待人工评审。按“不停止”策略继续 M1 中不依赖 G1 的任务。

## M1：数据主链与 UI shell

| ID | 任务 | 状态 | 依赖 | Gate |
|---|---|---|---|---|
| T1.1 | Ingest v2 | DONE | T0.3, T0.4 | — |
| T1.2 | Query v2 + 查询治理 | DONE | T1.1 | — |
| T1.3 | 新 UI shell | DONE | T0.2 | — |
| T1.4 | 总览页 | DONE | T1.2, T1.3 | — |
| T1.5 | 事件中心 + 详情 + 证据面板 | DONE | T1.2, T1.3 | — |
| T1.6 | 统一搜索 | DONE | T1.2 | — |
| T1.7 | M1 验收 | DONE | T1.1–T1.6 | G2 |

## M2：ATT&CK 与 Incident

| ID | 任务 | 状态 | 依赖 | Gate |
|---|---|---|---|---|
| T2.1 | ATT&CK 元数据与映射 | DONE | T1.1 | — |
| T2.2 | 阶段状态机 | DONE | T2.1 | — |
| T2.3 | 实体图与关联 | DONE | T2.1 | — |
| T2.4 | Incident API/生命周期 | DONE | T2.2, T2.3 | — |
| T2.5 | 攻击链/时间线 UI | DONE | T2.4, T1.3 | — |
| T2.6 | ATT&CK 覆盖率 | DONE | T2.1, T2.4 | — |
| T2.7 | 关联验证 | DONE | T2.2–T2.6 | G3 |

> Gate G3：`READY_FOR_REVIEW`。3 条合成攻击链通过 builder/阶段状态机验证；真实 PCAP/EVTX 回放待测试 VM。

## M3：Agent、RASP、响应

| ID | 任务 | 状态 | 依赖 | Gate |
|---|---|---|---|---|
| T3.1 | `ly-agent` supervisor | DONE | T0.2 | — |
| T3.2 | Linux Elkeid 集成 | CANCELLED | T3.1 | — |
| T3.3 | Windows Wazuh 集成 | CANCELLED | T3.1 | — |
| T3.4 | OpenRASP Java/PHP | REVIEW | T3.1 | — |
| T3.5 | Elkeid RASP Python/Go/Node | CANCELLED | T3.1 | — |
| T3.6 | Agent 门面/API/UI | REVIEW | T3.2, T3.3 | — |
| T3.7 | 安装器/自检/回滚 | REVIEW | T3.1–T3.6 | — |
| T3.8 | 响应审批/时间窗/回滚 | DONE | T3.6 | — |
| T3.9 | 横向移动检测 | DONE | T2.3, T3.2, T3.3 | G4 |

> Gate G4：`READY_FOR_REVIEW`。Agent supervisor/provider、RASP 配置、响应策略、
> 横向移动实时接入已完成；安装自检/干净机回滚仍待 ESXi 凭据。Windows/Elkeid 已取消。

## M4：内容、抓包、性能、交付

| ID | 任务 | 状态 | 依赖 | Gate |
|---|---|---|---|---|
| T4.1 | 内容同步服务 | REVIEW | T1.1 | — |
| T4.2 | Suricata/ET Open 集成 | REVIEW | T4.1 | — |
| T4.3 | `ly_probe` 产品化补丁 | DONE | T0.0 | — |
| T4.4 | `ly_probe` 规则转换 | DONE | T4.3 | — |
| T4.5 | Capture doctor | REVIEW | T4.3 | — |
| T4.6 | 查询性能与压测 | REVIEW | T1.2, T4.2 | — |
| T4.7 | 打包与 Compose profiles | REVIEW | T3.7, T4.2 | — |
| T4.8 | 文档/许可/安全审计 | REVIEW | 全部 | G5 |

## Gate 定义

- **G1**：Event v2 + 证据模型 + 许可边界通过评审。
- **G2**：UI shell + 查询性能（7 天 p95 < 2s）通过。
- **G3**：3 条 ATT&CK 链路验证通过。
- **G4**：Agent 安装/回滚 + 响应安全护栏通过。
- **G5**：ESXi 测试机全量验收通过，可发布。当前：`PASS_WITH_EXCEPTIONS`（2026-10-19，12 服务健康、Pingora 前端、Event v2/Incident、真实 Agent/资产/心跳、YARA、Python/Java/PHP/Node/.NET RASP、OpenRASP alarm→component alerts、Wazuh manager 本地告警进入 NDR/XDR、全部响应动作审批/执行/回滚、SeaweedFS 证据对象存储、横向移动实时接入、Suricata→Vector→ly-server、自签 UI 验收通过；clean VM、ESXi 快照、离线 digest 见例外）。

> 2026-10-20：lyprobe NetFlow v9 collector、flows/sessions 证据链、规则中心 lyprobe 引擎与 eBPF→auditd→procfs
> 进程采集已实现并验证；T4.3/T4.4 继续保留 REVIEW，待 clean VM 安装/回滚验收。

> 2026-10-20 二次回归：17 页面 UI 巡检与定向回归通过；规则中心/流量观测/eBPF 来源/NetFlow 地址过滤已修复。
> 剩余 R1 规则源冷启动、R2 Incident 冷启动为性能优化项。

> 2026-10-20 生产级最终验收：功能/UI/Agent/lyprobe/规则/响应/证据通过；6 条重复路由已重定向并删除页面；
> security-engine CPU budget 重启循环已修复。发布级例外：clean VM 安装回滚、20k EPS 容量复测。

> 2026-10-29：P1 整体防护/自动值守、P2 Suricata 57 + lyprobe 9 规则集、P3 RASP
> 请求级 24 条 CRS 规则完成；上游 ly_probe 已构建并以独立 systemd 进程部署到 `.241`，
> 真实 SQLi 命中 `THREAT_TYPE=SQL/CRUD` 且 `threat_events` 落库。功能验收扩展为
> **38/38**；离线发布包 `release-v60.tgz` 与 SHA256 已生成。
> 2026-10-30 追加：移除流量规则面板；SSH 成功登录与低价值进程噪声抑制；
> YARA 扫描路径扩展到真实目录；修复规则同步审计 resource 为空导致的上游同步失败。
> 剩余发布级例外：clean VM 安装/回滚、ESXi 快照、10k EPS 容量复测、人工 G1–G5 签字。
> 2026-11-11：界面可读化与归因修正（P0 验收遗留）DONE。四个检测面与攻击链详情
> 改为中文叙述；受害服务器取报文目的地址，请求域名单列，X-Forwarded-For 仅作参考；
> 主机侧检测点名主机。`.125` 真机 revision `f223d254` 验收通过，四个检测面 200，
> 攻击链 10/10 条证据可读。详见 `PROGRESS.md` 与 `DECISIONS.md` D-020。
> 2026-11-12：巡检与降噪 DONE。服务端过滤旧 Agent 的 root cron privilege-use；
> LY-CS-003 排除阿里云 WAF / Azure Traffic Manager 长标签；SNMP public 扫描
> 每源每小时 1 条；修复 `.125` 规则源漂移并重新导出（57/8，overlap 0）。
> 历史噪声 54 条已备份。详见 `docs/dev/ALERT-TUNING-2026-11-12.md`。
> 2026-11-13：巡检发现 EVE 告警入库停摆（threat_events 停在 11-11 16:01Z）。
> 三个修复：分块读取、state 丢失重放、EVE session 类型过滤；`.125` 已部署
> `main-1a44dd6`，16:00Z 的 34/34 条 alert 恢复入库。详见
> `docs/dev/ALERT-TUNING-2026-11-12.md` 第 6 节。

## 2026-12-04：生产闭环专项

| ID | 任务 | 状态 | 验收 |
|---|---|---|---|
| R1 | 规则同步锚定本地 02:00 + jitter + 启动宽限 | DONE | `.125` 重启后未触发同步，下次 02:05 |
| R2 | 规则新鲜度按源计算 | DONE | 单源 stale 不再被其他源掩盖 |
| R3 | 排除 `catalog-%` 占位版本 | DONE | PT 显示真实 `last_sync_at` |
| R4 | PT Research 可用源与跳转域名 | DONE | 137 条转换，bundle 激活，freshness ok |
| R5 | 安全引擎 CPU 预算让出，不重启 | DONE | engine `restart_count=0`，预算用尽只降级 |
| R6 | 采集关闭态与全关闭汇总 | DONE | `/debug/components` capture=disabled |
| R7 | `/healthz` `/readyz` `/metrics` | DONE | `.125` 分别 200/200/200，ready=true |
| R8 | 健康检查纳入 DB/Redis/ClickHouse/队列/引擎原因 | DONE | `/api/v1/health` dependencies 全 ok，se fresh=1 |
| R9 | 统一检索下推 SQL + keyset | DONE | `threat_events` 5504 条，翻页无重叠 |
| R10 | ClickHouse 查询预算 + 时间投影 | DONE | 1.3–1.6s；EXPLAIN 使用 sessions_by_time |
| R11 | 默认管理员口令 fail-closed | DONE | 空值报错，安装器生成随机密码 |
| R12 | 会话 fallback 请求超时 | DONE | 8s context，CH 6s，冷请求 1.14–1.32s |
| R13 | 规则激活 canary/自动回滚 | DONE | PT 同步 15.7s（含 10s canary），engine 健康 |
| R14 | ClickHouse COUNT/SELECT 并发 | DONE | PR #42，冷请求 p99 < 2s |
| R15 | ClickHouse 系统日志 TTL/truncate | DONE | 112G → 13G，热请求 1.3–1.4s |
| R16 | logrotate 状态锁冲突 | DONE | 独立 state，systemctl 启动成功 |
| R17 | PG/CH 备份 | DONE | 203MB dump + 4.1GB CH tgz |
| R18 | traffic/audit 保留 | DONE | 手动清理 + 30d audit 代码 |
| R19 | 历史备份表/旧镜像 | DONE | -911MB / -596MB |
| R20 | events:xdr 无效 group | DONE | 删除 server-workers，xdr-processor lag 0 |

详见 `PROGRESS.md` 2026-12-04 和两份设计文档。后续 P0/P1（`/metrics`、
health/readiness、查询下推）仍按设计文档推进。

## 2026-12-20：IO 巡检与 ClickHouse 回归

| ID | 任务 | 状态 | 验收 |
|---|---|---|---|
| R21 | 定位 Linux IO 报错（fd0 软驱探测） | DONE | blacklist floppy，/dev/fd0 消失，sda 无错误 |
| R22 | 修复 ClickHouse config.d 挂载覆盖 listen_host | DONE | health healthy，traffic_sessions 恢复写入 |
| R23 | 会话语义流 lag 回追 | IN_PROGRESS | lag 314k 持续下降，spool 不增长 |
| R24 | consumer spool 349k 文件持久化与重放 | TODO | 宿主卷 + 重放路径，重建不丢失 |
| R25 | traffic_sessions 批量写入消除 merge 风暴 | TODO | 15 分钟 NewPart 显著下降，iowait < 10% |
| R26 | 定时备份 timer（PG + CH） | TODO | 每日自动备份并校验 |
