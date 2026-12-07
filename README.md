# Netdata Topo Ping

一个面向多跳转发 / 跨境链路场景的 **Netdata 拓扑可视化延迟与流量监控面板**。  
前端采用 **单文件、零构建、零外部 CDN 依赖** 的纯原生 HTML/CSS/JS；可选搭配纯 Python 3 标准库的轻量后端，实现类似探针的网页动态增删 TCP / ICMP 延迟监控。

![Preview](docs/preview.png)

## ⚡ 一键部署（主控 + 子节点免 Netdata）

### 1. 主控机一键安装（Debian / Ubuntu）
一条命令装完精简 Netdata 底座（仅监听 `127.0.0.1`）、前端面板、脱敏与探针管理 API 及安全加固 Nginx：

```bash
curl -fsSL https://raw.githubusercontent.com/KJ20051223/netdata-topo-ping/main/install-parent.sh | sudo bash
```
- 运行后自带交互向导：**直接回车默认纯 IP 访问**（自动输出 `http://公网IP/`），也可选 `2` 绑定自定义域名并一键申请 Let's Encrypt HTTPS 证书；支持非交互参数 `--domain <域名> --port <端口> --ssl`。
- 查看自动生成的管理口令：`sudo grep ADMIN_TOKEN /opt/netdata-topo-api/env`

### 2. 子节点一键接入（免装 Netdata · 免 SSH · ~10 MiB 内存）
1. 打开网页 → 右上角输入 `ADMIN_TOKEN` 解锁管理员 → 切到「探针与归属」；
2. 点击 **「+ 接入新机器（生成一键命令）」**，复制命令在目标机器粘贴回车（仅需运行一次）：
   ```bash
   curl -fsSL https://raw.githubusercontent.com/KJ20051223/netdata-topo-ping/main/agent/install-agent.sh \
     | sudo bash -s -- --url 'https://ping.example.com' --id 'ag-xxxxxx' --token '<AGENT_TOKEN>'
   ```
3. 几秒后新机器自动出现在画布上并亮起在线状态；开启「画布拖拽编辑」**直接拉连线**到任意目标节点，填好 IP/端口即可自动开始测速（无需再进终端，删线/改端口自动同步）。

## 给 AI 的一句话部署提示词

如果你在服务器上使用 Claude Code / Codex / OpenClaw / Antigravity 等 AI 运维助手，直接复制下面这句话发给它即可自动完成适配与部署：

> 请克隆 https://github.com/KJ20051223/netdata-topo-ping 并阅读 README.md，结合我当前服务器上的 Netdata（按「Netdata 最小化原则」仅保留 `portcheck` / `ping` / 可选 `tunnel.traffic` 并关闭无关重插件、在子机 `stream.conf` 开启图表白名单过滤），帮我部署单文件前端 `frontend/index.html`、配置带白名单与脱敏代理的 Nginx 反代，并按需安装可选的 `backend/probe_api.py` 探针管理服务与 `agents.json`，完成后验证 `/api/v3/data` 与 `/api/probes/meta` 正常返回，并将访问地址及口令文件路径（切勿在对话中明文输出 `ADMIN_TOKEN`）告诉我。

## 核心依赖：Netdata

> **本项目强依赖 [Netdata](https://github.com/netdata/netdata) 作为底层探测与时序数据引擎。**  
> 前端通过同源接口 `GET /api/v3/data` 直接读取 Netdata 的采集数据，不自带独立数据库。

| 依赖项 | 是否必需 | 用途说明 |
|---|---|---|
| **Netdata**（含 `go.d` 插件） | **必需** | 提供 `portcheck`（TCP 建连延迟与状态）与 `ping`（ICMP 丢包与 RTT）数据，多节点通过 Netdata Parent-Child Streaming 汇聚到主节点 |
| **Nginx / Caddy** | **必需** | 同源托管单文件 `frontend/index.html`，并对 `/api/v3/data` 做 `contexts` 白名单反代 |
| **Python 3（标准库）** | 可选 | 仅在使用网页动态增删探测（`backend/probe_api.py`）时需要，零 `pip` 依赖 |
| **nftables + Netdata 自定义图表** | 可选 | 如需展示单隧道实时流量（`tunnel.traffic`），按约定格式上报至 Netdata 即可自动识别 |

## Netdata 最小化原则（低配小鸡友好）

Netdata 默认全开很重（`eBPF`、`ML`、`health`、全套系统采集插件等），但本项目**只把 Netdata 当成「1 秒精度探测采集器 + 多机串流汇聚 + 时序引擎」**，不需要它做主机监控后台。按以下最小化原则配置后，**1 核 512 MiB 小鸡也能轻松稳定运行**：

- **只保留必要插件**：主/子机全部关闭 `ebpf`、`ml`、`health`、`otel`、`apps`、`proc`、`diskspace`、`cgroups`、`tc`、`systemd-journal`、`network-viewer`、`statsd` 等重型插件；`go.d.conf` 设 `default_run: no`、`max_procs: 1`，仅开启 `ping` 与 `portcheck`。
- **子机无盘无 Web + 流白名单过滤**：子机设 `[db] db = ram`（`retention = 300`）、`[web] mode = none`，并在 `stream.conf` 加 `send charts matching = portcheck_* ping_* tunnel.*`，可削减主节点约 85% 的接收带宽与解析开销。
- **主节点限内存与微缓存**：主节点使用 `storage tiers = 1`、`dbengine page cache size = 8MiB`、`web server threads = 2`、`[cloud] enabled = no`，可选以零派生 [light-probe-plugin.py](deploy/netdata/light-probe-plugin.py) 替换主节点 `go.d.plugin`，配合 Nginx 微缓存合并并发轮询。
- **实测资源开销（4 节点 · 1 秒轮询 + 30s 增量缓冲）**：
  - **子机**：Netdata 主进程约 **24 MiB 内存、~1% CPU**；
  - **主节点（1C 512M）**：汇聚 4 台机器 + 1 秒历史存储 + 托管网页，整机稳态 CPU 仅 **3%–5%**（idle 93%–96%），仍剩余 **190–200 MiB** 可用内存。

开箱即用的精简模板见 [deploy/netdata/minimal-parent.example.conf](deploy/netdata/minimal-parent.example.conf) 与 [deploy/netdata/minimal-child.example.conf](deploy/netdata/minimal-child.example.conf)。

## 功能特性

- **四层自适应拓扑画布**：支持 `用户（粉色虚线 · 仅延迟）→ 入口 → 中转 → 落地` 任意多跳 DAG 自动排版，支持跨列连线弧线绕行、平滑流线/直角折线切换、**多入口/多落地逐条路径延迟明细**（悬停或点击节点在画布下方无遮挡列出所有端到端路线与逐跳延迟拆分），并针对手机竖屏、平板与 2K/4K 超大屏做了全套响应式适配。
- **画布直接拖拽编辑**：开启「画布拖拽编辑」即可拖动节点调位置（12px 网格吸附）、拖右侧蓝点连线、点击连线 `✂ 剪断连线` 或绑定单隧道流量、点击/右键节点就地改名与换国旗，一键「自动对齐排版」。
- **零配置自动适配新环境**：自动发现 Netdata 中的 `portcheck_*` 与 `ping_*` 探测及 `nodes` 主机名，后端新增/删除探测自动同步增删节点；部署到全新 Netdata 环境时自动清空示例预设并按当前环境生成拓扑。
- **详细探测与双向流量走势**：点击任意节点或连线滑出详情抽屉，展示近 60 秒平均延迟、TCP 失败率、ICMP 丢包率、可交互 Canvas 历史延迟曲线（30m / 1h / 6h，含均值/最低/P95/峰值）及可选 `tunnel.traffic` 双向流量曲线。
- **生产级公开展板安全加固**：支持 `/api/v3/data` 服务端透明脱敏（自动隐藏所有真实目标 IP、落地域名与业务端口）、管理员口令解锁后才显示「导出快照」与编辑功能、Nginx 固定白名单防缓存穿透、`ssl_reject_handshake` + Cloudflare 回源校验防源站泄露，以及 Netdata 原生端口 ACL + `nftables` 双保险。
- **可选探针管理后端（`/api/probes`）**：输入管理口令后直接在网页新增 `仅 TCP（防禁 Ping）` / `TCP + ICMP` / `仅 ICMP` 探测，内置私网与 DNS 解析防 SSRF 校验、非破坏性 YAML 标记块写入及 `--sync` 换机一键迁移。
## 目录结构

```text
netdata-topo-ping/
├── install-parent.sh               # 主控一键安装脚本（精简 Netdata + API + Nginx + 前端）
├── agent/
│   ├── topo_agent.py               # 子节点轻量纯 HTTPS 探针 Agent（免 Netdata / 免 SSH / ~10 MiB）
│   └── install-agent.sh            # 子节点一键接入脚本（支持 --uninstall）
├── frontend/
│   └── index.html                  # 单文件零构建前端（直接部署即可）
├── backend/
│   ├── probe_api.py                # 探针管理、Agent 下发/上报与透明脱敏 API（纯 Python 3 标准库）
│   ├── install.sh                  # 仅安装后端 systemd 服务脚本
│   ├── agents.example.json         # 入口机连接清单示例
│   └── README.md                   # 后端 API 文档与安全机制
├── deploy/
│   ├── nginx.example.conf               # 推荐 Nginx 反代配置（含白名单、微缓存、/api/agent/、ssl_reject_handshake）
│   ├── cloudflare-realip.sh             # 一键生成 Cloudflare 官方回源 IP 与防绕过配置
│   ├── netdata-port-guard.nft.example   # 独立 nftables 规则：锁死 Netdata 端口仅本机与子机可连
│   └── netdata/
│       ├── minimal-parent.example.conf  # 主节点极简低占用配置（单层库 + 8MiB 缓存 + ACL）
│       ├── minimal-child.example.conf   # 子机极简配置（mode=ram + mode=none + 流过滤）
│       ├── light-probe-plugin.py        # 零派生轻量双栈 TCP/ICMP 插件（替代主节点 go.d.plugin）
│       └── agent-ingest-plugin.py       # 主控 Netdata 接收插件（将 HTTPS Agent 上报结果写入 dbengine）
│       ├── parent-acl.example.conf      # Netdata 主节点 [web] ACL 与子机 stream.conf 过滤模板
│       ├── portcheck.example.conf       # Netdata go.d/portcheck.conf 示例
│       ├── ping.example.conf            # Netdata go.d/ping.conf 示例
│       └── tunnel_traffic.md            # 可选：tunnel.traffic 单隧道流量上报规范
├── tests/                          # 后端 & 前端核心纯函数自动化单元测试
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

## 公开展示安全加固（推荐）

如需将监控页公开发布给他人浏览，建议完整启用以下防护层（对应模板均在 `deploy/` 中）：

1. **API 透明脱敏（防 F12 泄露目标 IP / 落地域名 / 业务端口）**：将 `/api/v3/data` 经由 `backend/probe_api.py` 转发，自动清空 `summary.labels` 并把所有 `portcheck` 端口重写为 `port_0`、`ping` 目标（含 IPv6 与带 `.` 任务名）重写为 `_target`，同时按字段白名单清洗 `/api/probes/meta` 与拓扑 `ipMask`/`subtitle`；脱敏代理内建进程级 `LifoQueue` HTTP Keep-Alive 连接池与 `result.data` 数值矩阵零解析旁路（仅解析 ~4 KB 元数据），CPU 与内存开销显著低于整包反序列化。
2. **游客权限隔离**：未解锁「🔒 管理员」时隐藏并拦截「导出快照」、画布编辑与全部 `/api/probes` 写接口（服务端使用 `hmac.compare_digest` 校验 Bearer Token）；如需同时对游客隐藏实时带宽，可在 `probe_api.py` 将 `"tunnel.traffic"` 移入 `ALLOWED_ADMIN_CONTEXTS`。
3. **锁死 Netdata 原生端口（防绕过 Nginx 直扫面板）**：参考 `deploy/netdata/parent-acl.example.conf` 配置 `allow dashboard from = localhost`，并配合 `deploy/netdata-port-guard.nft.example` 在内核层仅放行本机与子机 IP（IPv4 + IPv6）。
4. **防源站直连与伪造限速头**：如前端接入 Cloudflare，运行 `deploy/cloudflare-realip.sh` 生成官方回源 IP 段配置，开启 `default_server` 的 `ssl_reject_handshake on`（拒绝裸 IP 吐证书），并对非 CF 来源返回 `444`（80 端口保留 `/.well-known/acme-challenge/` 供 Certbot 自动续签）。
5. **防缓存穿透与资源压降**：Nginx 与后端双层限定 `contexts`、`after`、`points` 固定白名单并采用规范化 `proxy_cache_key`（忽略随机查询参数）；后端对实时查询返回 `X-Accel-Expires: 1`、历史窗口（`after <= -1800`）返回 `X-Accel-Expires: 5`，配合 systemd `MALLOC_ARENA_MAX=1` 与子机 `stream.conf` 的 `send charts matching = portcheck_* ping_* tunnel.*`，可在保持 1 秒轮询的同时大幅压低主节点 CPU 与内存占用。

## License

[MIT](LICENSE)

