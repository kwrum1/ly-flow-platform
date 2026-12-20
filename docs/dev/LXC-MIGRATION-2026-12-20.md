# LyFlow 迁移到 PVE LXC 记录（2026-12-20）

- 目标：把 `10.1.18.125` 的 LyFlow 平台迁移到上饶师院 PVE 集群（6 节点，Quorate）的 LXC 容器。
- 用户确认：可重新部署；只保留一个管理口 + 一个镜像口；IP 自定；不需要保留原始日志。

## 1. 容器配置（CTID 100，pve06）

| 项 | 值 | 依据 |
|---|---|---|
| 宿主节点 | pve06（10.80.0.186，48 线程 / 251G 内存，本地池健康） | 现有负载低（仅 gitea LXC），CPU/内存余量充足 |
| 资源 | `cores: 8`、`memory: 16384`、`swap: 4096` | 原 VM 8 vCPU / 10GB 内存（已用 ~7.4GB），留余量 |
| 根盘 | `local-lvm:vm-100-disk-0` 200G（thin） | 迁移后已用约 35G（含 11G 旧备份），约 5 倍余量 |
| 模板/系统 | `local:vztmpl/ubuntu-24.04-standard_24.04-2_amd64.tar.zst` | 与原机 Ubuntu 24.04 一致 |
| 管理口 | `net0: name=eth0,bridge=vmbr1,tag=500,ip=10.1.18.125/24,gw=10.1.18.1` | VLAN500 原业务网；沿用原 IP，前端/Agent 无需改地址 |
| 镜像口 | `net1: name=mirror0,bridge=vmbr1,trunks=404;405;500;880` | Suricata / local-mirror 捕获口；接口名与原 `.env` 匹配 |
| 其他 | `features: nesting=1,keyctl=1`、`unprivileged: 1`、`onboot: 1` | Docker-in-LXC |

容器内 Docker 兼容配置（写入 `/etc/pve/nodes/pve06/lxc/100.conf`）：

```text
lxc.apparmor.profile: unconfined
lxc.cgroup2.devices.allow: a
lxc.cap.drop:
lxc.mount.auto: proc:rw sys:rw
lxc.mount.entry: /dev/null sys/module/apparmor/parameters/enabled none bind,ro,create=file 0 0
```

- 说明：Docker 29 在无特权 LXC 中会读取 `/sys/kernel/security/apparmor/profiles` 触发
  `Could not check if docker-default AppArmor profile was loaded`。
  将 `/sys/module/apparmor/parameters/enabled` 绑定为 `/dev/null` 让 Docker 认为
  AppArmor 未启用；同时在 `/opt/ly-flow-platform/docker-compose.override.yml`
  给 9 个服务加 `security_opt: ["apparmor=unconfined"]`（LXC 专用覆盖）。
- `.env` 调整：`MANAGEMENT_INTERFACE=eth0`（原 `mgmt0`），其余不变。

## 2. 部署与数据

- Docker 包与原机一致：`docker.io 29.1.3` + `docker-compose-v2 2.40.3`（Ubuntu 24.04 源）。
- 复制 8 个在用镜像、11 个命名卷（PG 1.5G / Redis 3.8G / CH 12G 等）、
  `/opt/ly-flow-platform`（含 rules/.sisyphus/`.env`）、`/opt/lyflow-backup`（11G）、
  宿主 4 个 systemd timer/unit、`/usr/local/bin/lyflow-*`、logrotate 配置。
- 启动：`cd /opt/ly-flow-platform && docker compose up -d`，
  9/9 容器 healthy，`/api/v1/health` healthy，deps 全 ok，首页 200。
- 容器重启验证：`pct reboot 100` 后全部容器自动拉起；Redis 加载 AOF 约 107 秒，
  期间 security-engine 会重启等待，Redis 就绪后自动恢复 healthy。
- 旧 VM 保留在 `10.1.18.163`（netplan 已改），Docker 容器已 stop、4 个 lyflow timer 已 disable，
  可用于回滚；确认稳定后可关机/下线。

## 3. 日志轮转

| 项 | 配置 |
|---|---|
| Docker 容器 stdout | compose 已设 `json-file`，`max-size=20m`，`max-file=5`（9 容器已核验） |
| Docker 默认 | `/etc/docker/daemon.json`：`max-size=20m`，`max-file=3` |
| journald | `/etc/systemd/journald.conf.d/99-size.conf`：`SystemMaxUse=200M`、`MaxRetentionSec=30day` |
| Suricata EVE | `/etc/logrotate.d/lyflow-suricata-eve`：hourly、rotate 48、compress、copytruncate；由 `lyflow-eve-rotate.timer` 每小时调用（独立 state `/var/lib/logrotate/lyflow-status`） |
| 系统 logrotate | `logrotate.timer` enabled（每日） |
| 每小时巡检 JSON | `/etc/tmpfiles.d/lyflow-logs.conf`：`e /var/log/lyflow/hourly - - - 90d` |
| 业务 timer | `lyflow-et-open-refresh.timer`、`lyflow-eve-rotate.timer`、`lyflow-hourly-observe.timer`、`lyflow-redis-prune.timer` 全部 enabled |

## 4. 遗留：镜像口流量

- LXC 的 `mirror0` 已存在并 up，但 PVE 业务 trunk（`vmbr1`/BAGG3）只承载
  404/405/500/880 的普通业务流量，**没有原 ESXi 的镜像（SPAN）流量**。
  目前 `mirror0` 仅能看到本 VLAN 的广播/多播（约 0.6MB/8k 包）。
- 需要网络侧把原镜像源（原 `mirror0` 收到的带 VLAN tag 的镜像流量）引到 PVE 节点
  （如核心/旧华三 SPAN 到 PVE 上联，或按 PVE 规划以独立 VLAN 送入 `vmbr1`），
  并在 PVE 侧把容器 `mirror0` 对应 veth 设为 promisc/允许相应 VLAN；
  完成后 Suricata/local-mirror 即可恢复真实流量检测。
