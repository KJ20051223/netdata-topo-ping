# Backend Probe Manager API (`/api/probes`)

可选的轻量级后端管理服务（纯 Python 3 标准库、零第三方依赖），用于在网页中通过管理口令动态新增/删除入口机上的 Netdata `portcheck` / `ping` 探测任务。

> 如不需要网页端动态增删探测，可完全不部署本后端，直接部署 `frontend/index.html` 配合 Netdata `/api/v3/data` 即可使用。

## 接口列表

| 方法 | 路径 | 鉴权 | 说明 |
|---|---|---|---|
| `GET` | `/api/probes/meta` | 免鉴权（只读脱敏） | 返回入口机列表与探测展示元数据（掩码 IP、名称、类别、国旗），供前端自动编排 |
| `GET` | `/api/probes` | `Bearer <ADMIN_TOKEN>` | 获取完整入口机与受管探测清单 |
| `POST` | `/api/probes` | `Bearer <ADMIN_TOKEN>` | 新增探测（支持 `tcp_only` / `tcp` / `icmp`），非破坏性写入 Netdata 并平滑重载 `go.d.plugin` |
| `DELETE` | `/api/probes/<key>` | `Bearer <ADMIN_TOKEN>` | 移除指定受管探测并重载 `go.d.plugin` |
| `POST` | `/api/probes/sync` | `Bearer <ADMIN_TOKEN>` | 全量同步下发配置到指定或全部入口机 |

## 安全机制
- **非破坏性编辑**：仅操作 `portcheck.conf` / `ping.conf` 中 `# --- NETDATA-TOPO-MANAGED-START ---` 与 `# --- NETDATA-TOPO-MANAGED-END ---` 之间的区域，且拒绝与外部手动配置的 job 重名。
- **防 SSRF 校验**：拒绝回环、私网（RFC 1918 / RFC 6598 CGNAT）、链路本地及保留地址，且会对域名进行 DNS 解析并拦截解析到内网地址的目标。
- **仅监听本地**：默认绑定 `127.0.0.1:6367`，由 Nginx 统一反代并启用 HTTPS。

## 快速部署与换机迁移
```bash
sudo bash install.sh
# 编辑 /opt/netdata-topo-api/data/agents.json 填入实际入口机
# 换新入口机后一键还原该机器所有探测：
python3 /opt/netdata-topo-api/probe_api.py --sync entry-b
```
