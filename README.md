# Netdata Topo Ping

一个面向多跳转发 / 跨境链路场景的 **Netdata 拓扑可视化延迟与流量监控面板**。  
前端采用 **单文件、零构建、零外部 CDN 依赖** 的纯原生 HTML/CSS/JS；可选搭配纯 Python 3 标准库的轻量后端，实现类似探针的网页动态增删 TCP / ICMP 延迟监控。

![Preview](docs/preview.png)

## 给 AI 的一句话部署提示词

如果你在服务器上使用 Claude Code / Codex / OpenClaw / Antigravity 等 AI 运维助手，直接复制下面这句话发给它即可自动完成适配与部署：

> 请克隆 https://github.com/KJ20051223/netdata-topo-ping 并阅读 README.md，结合我当前服务器上的 Netdata（检查 `portcheck` / `ping` / 可选 `tunnel.traffic` 采集配置与节点串流状态），帮我部署单文件前端 `frontend/index.html`、配置带 `contexts` 白名单的 Nginx 反代，并按需安装可选的 `backend/probe_api.py` 探针管理服务与 `agents.json`，完成后用公网地址验证 `/api/v3/data`（及 `/api/probes`）全部返回 200 并把访问地址和管理口令发给我。

## 核心依赖：Netdata

> **本项目强依赖 [Netdata](https://github.com/netdata/netdata) 作为底层探测与时序数据引擎。**  
> 前端通过同源接口 `GET /api/v3/data` 直接读取 Netdata 的采集数据，不自带独立数据库。

| 依赖项 | 是否必需 | 用途说明 |
|---|---|---|
| **Netdata**（含 `go.d` 插件） | **必需** | 提供 `portcheck`（TCP 建连延迟与状态）与 `ping`（ICMP 丢包与 RTT）数据，多节点通过 Netdata Parent-Child Streaming 汇聚到主节点 |
| **Nginx / Caddy** | **必需** | 同源托管单文件 `frontend/index.html`，并对 `/api/v3/data` 做 `contexts` 白名单反代 |
| **Python 3（标准库）** | 可选 | 仅在使用网页动态增删探测（`backend/probe_api.py`）时需要，零 `pip` 依赖 |
| **nftables + Netdata 自定义图表** | 可选 | 如需展示单隧道实时流量（`tunnel.traffic`），按约定格式上报至 Netdata 即可自动识别 |

## 功能特性

- **四层自适应拓扑画布**：支持 `用户（粉色虚线 · 仅延迟）→ 入口 → 中转 → 落地` 任意多跳 DAG 自动排版，支持跨列连线弧线绕行、平滑流线/直角折线切换、悬停全链路联动追踪与端到端累计延迟计算。
- **画布直接拖拽编辑**：开启「画布拖拽编辑」即可拖动节点调位置（12px 网格吸附）、拖右侧蓝点连线、点击连线 `✂ 剪断连线` 或绑定单隧道流量、点击/右键节点就地改名与换国旗，一键「自动对齐排版」。
- **零配置自动适配新环境**：自动发现 Netdata 中的 `portcheck_*` 与 `ping_*` 探测及 `nodes` 主机名，后端新增/删除探测自动同步增删节点；部署到全新 Netdata 环境时自动清空示例预设并按当前环境生成拓扑。
- **详细探测与双向流量走势**：点击任意节点或连线滑出详情抽屉，展示近 60 秒平均延迟、TCP 失败率、ICMP 丢包率、可交互 Canvas 历史延迟曲线（30m / 1h / 6h，含均值/最低/P95/峰值）及可选 `tunnel.traffic` 双向流量曲线。
- **无后端一键固化发布**：编辑满意后可直接导出固化了最新配置的 `index.html` 覆盖上线，或生成 `#cfg=` 配置分享链接、离线 HTML 快照。
- **可选探针管理后端（`/api/probes`）**：输入管理口令后直接在网页新增 `仅 TCP（防禁 Ping）` / `TCP + ICMP` / `仅 ICMP` 探测，内置私网与 DNS 解析防 SSRF 校验、非破坏性 YAML 标记块写入及 `--sync` 换机一键迁移。
## 目录结构

```text
netdata-topo-ping/
├── frontend/
│   └── index.html                  # 单文件零构建前端（直接部署即可）
├── backend/
│   ├── probe_api.py                # 可选：/api/probes 后端探针管理服务（纯 Python 3 标准库）
│   ├── install.sh                  # 一键注册 systemd 服务脚本
│   ├── agents.example.json         # 入口机连接清单示例
│   └── README.md                   # 后端 API 文档与安全机制
├── deploy/
│   ├── nginx.example.conf          # 推荐 Nginx 反代配置（含 contexts 白名单）
│   └── netdata/
│       ├── portcheck.example.conf  # Netdata go.d/portcheck.conf 示例
│       ├── ping.example.conf       # Netdata go.d/ping.conf 示例
│       └── tunnel_traffic.md       # 可选：tunnel.traffic 单隧道流量上报规范
├── demo/
│   └── preview_server.js           # 零依赖本地演示服务器
└── docs/
    └── preview.png                 # 界面预览图
```

## 快速体验（无需安装 Netdata）

```bash
node demo/preview_server.js
# 浏览器打开 http://127.0.0.1:8080 （演示管理口令：demo123）
```

## 生产部署

### 1. 配置 Netdata 探测（必需）
参考 `deploy/netdata/portcheck.example.conf` 和 `ping.example.conf` 在对应探测节点配置 `go.d` 任务（建议 `update_every: 5`），多台入口机通过 Netdata Streaming 串流至主节点。

### 2. 部署单文件前端与 Nginx 白名单反代（必需）
1. 将 `frontend/index.html` 复制到服务器静态目录（例如 `/var/www/netdata-topo/index.html`）。
2. 参考 `deploy/nginx.example.conf` 配置 Nginx，**强烈建议限制 `/api/v3/data` 的 `contexts` 白名单**，仅放行：
   - `portcheck.status|portcheck.latency|ping.host_packets`（必需）
   - `ping.host_rtt`（可选，用于纯 ICMP 探针延迟）
   - `tunnel.traffic`（可选，用于单隧道实时流量与双向曲线）

### 3. 部署网页探针管理后端（可选）
如需在网页输入口令直接新增/删除第一跳入口机的 TCP/ICMP 探测，在 Netdata 主节点执行：
```bash
cd backend
sudo bash install.sh
```
随后按提示编辑 `/opt/netdata-topo-api/data/agents.json`，并在 Nginx 加入 `location ^~ /api/probes` 反代规则即可。详细说明见 [backend/README.md](backend/README.md)。

### 更换入口机一键恢复探测
中心服务将入口机清单与受管探测持久化在 `agents.json` 与 `probes.json`。更换入口机时，只需修改 `agents.json` 中的新主机 IP 并执行：
```bash
python3 /opt/netdata-topo-api/probe_api.py --sync <agent_id>
```

## License

[MIT](LICENSE)

