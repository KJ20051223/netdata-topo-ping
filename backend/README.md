# Backend Probe Manager API (`/api/probes`)

可选的轻量级后端管理服务（纯 Python 3 标准库、零第三方依赖），用于在网页中通过管理口令动态新增/删除入口机上的 Netdata `portcheck` / `ping` 探测任务。

> 如不需要网页端动态增删探测，可完全不部署本后端，直接部署 `frontend/index.html` 配合 Netdata `/api/v3/data` 即可使用。

## 接口列表

| 方法 | 路径 | 鉴权 | 说明 |
|---|---|---|---|
| `GET` | `/api/v3/data` | 公开白名单（脱敏） | 透明代理 Netdata v3 时序数据，清空 `summary.labels` 并脱敏端口与目标（含 IPv6/带 `.` 任务名），支持 `X-Accel-Expires` 分级缓存 |
| `GET` | `/api/probes/meta` | 免鉴权（只读脱敏） | 返回入口机列表、脱敏探测元数据、字段白名单清洗后的公开拓扑与持久化全量累计流量 `trafficTotals` |
| `GET` | `/api/probes` | `Bearer <ADMIN_TOKEN>` | 获取完整入口机与受管探测清单 |
| `POST` | `/api/probes` | `Bearer <ADMIN_TOKEN>` | 新增探测（支持 `tcp_only` / `tcp` / `icmp`），原子写入 Netdata 并热重载 `light_probe`/`go.d.plugin` |
| `DELETE` | `/api/probes/<key>` | `Bearer <ADMIN_TOKEN>` | 移除指定受管探测并平滑重载 |
| `POST` | `/api/probes/topology` | `Bearer <ADMIN_TOKEN>` | 持久化公开拓扑配置（强制字段白名单与脱敏清洗） |
| `DELETE` | `/api/probes/topology` | `Bearer <ADMIN_TOKEN>` | 重置服务端已保存拓扑 |
| `POST` | `/api/probes/traffic/reset` | `Bearer <ADMIN_TOKEN>` | 清零不限时间持久化累计流量计数器 |
| `POST` | `/api/probes/sync` | `Bearer <ADMIN_TOKEN>` | 全量同步下发配置到指定或全部入口机 |

## 安全机制
- **非破坏性原子编辑**：仅操作 `portcheck.conf` / `ping.conf` 中 `# --- NETDATA-TOPO-MANAGED-START ---` 与 `# --- NETDATA-TOPO-MANAGED-END ---` 之间的区域，自动适配原文件缩进、`jobs: []` 与后置顶层键，写入前留存 `.bak` 并使用临时文件原子替换。
- **防 SSRF 校验**：拒绝回环、私网（RFC 1918 / RFC 6598 CGNAT 及 `::ffff:100.64.0.0/10` IPv4-mapped IPv6）、链路本地及保留地址，且会对域名进行 DNS 解析并拦截解析到内网地址的目标。
- **并发与沙箱**：使用进程级 `LifoQueue` HTTP Keep-Alive 连接池，SSH 同步使用独立 `SYNC_LOCK`（不阻塞公开读接口 `/api/probes/meta`），所有远端路径均经 `shlex.quote` 转义，并附带 `systemd` 最小权限沙箱配置。

## 快速部署与换机迁移
```bash
sudo bash install.sh
# 编辑 /opt/netdata-topo-api/data/agents.json 填入实际入口机
# 换新入口机后一键还原该机器所有探测：
python3 /opt/netdata-topo-api/probe_api.py --sync entry-b
```
