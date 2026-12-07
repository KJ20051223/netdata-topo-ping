# Netdata Topo Ping

一个面向多跳转发 / 跨境链路场景的 **网络拓扑可视化延迟与双向流量监控面板**。  
采用 **「主控单机极简 Netdata 时序底座 + 子节点免 Netdata 纯 HTTPS 轻量 Agent + 零构建单文件前端」** 架构：主控一条命令装好，子节点免装 Netdata、免配置 SSH、免开入站端口，粘贴一条命令 3 秒上画布，网页直接拖拽拉线即可增删延迟监控。

![Preview](docs/preview.png)

## ⚡ 一键部署

### 1. 主控机一键安装（Debian / Ubuntu）
一条命令自动完成极简 Netdata 底座（仅监听 `127.0.0.1`）、单文件前端、脱敏与 Agent 管理 API（`/api/probes` + `/api/agent/`）以及安全加固 Nginx 的安装与自启：

```bash
curl -fsSL https://raw.githubusercontent.com/KJ20051223/netdata-topo-ping/main/install-parent.sh | sudo bash
```

- **全程中文交互向导**：直接连按回车默认「纯 IP 访问 + 80 端口」（装完自动输出 `http://公网IP/`）；也可选择 `2` 绑定自定义域名并一键用 `certbot` 申请免费 Let's Encrypt HTTPS 证书。
- 支持非交互参数：`--domain ping.example.com --port 80 --ssl`（或 `-y` 直接默认纯 IP）。
- 查看自动生成的管理员口令：`sudo grep ADMIN_TOKEN /opt/netdata-topo-api/env`

### 2. 子节点一键接入（免 Netdata · 免 SSH · ~10 MiB 内存）
1. 打开主控网页 → 点击右上角 **「🔒 管理员」** 输入口令解锁；
2. 点击顶部栏 **「+ 接入新机器」** → 填机器名称、地区、角色 → 复制生成的一键命令在目标机器粘贴回车（每台机器仅需执行这一次）：
   ```bash
   curl -fsSL https://raw.githubusercontent.com/KJ20051223/netdata-topo-ping/main/agent/install-agent.sh \
     | sudo bash -s -- --url 'https://你的主控地址' --id 'ag-xxxxxx' --token '<AGENT_TOKEN>'
   ```
   *(卸载子节点只需追加 `--uninstall`)*
3. 几秒后新机器自动亮起 **`● 在线`** 并出现在画布上：
   - **画布拖拽拉线测速**：开启「画布拖拽编辑」，从已接入机器右侧蓝点拖线连到任意目标节点，填好目标 IP/域名与端口即可自动开始测速；
   - **用户端延迟测试**：点击顶部栏 **「+ 用户端延迟测试」** 即可快速增删 `仅 TCP（防禁 Ping）` / `TCP + ICMP` / `仅 ICMP` 探测，子节点 10 秒内自动同步，无需再次登录终端。

> **给 AI 的一句话部署提示词**：  
> 请克隆 https://github.com/KJ20051223/netdata-topo-ping 并阅读 README.md，结合当前服务器环境帮我运行或适配 `install-parent.sh` 部署主控（保留极简 Netdata 底座与安全加固 Nginx），完成后验证 `/api/v3/data` 与 `/api/probes/meta` 正常返回，并将访问地址与查看 `ADMIN_TOKEN` 的命令告诉我（切勿明文输出口令）。

## 架构与核心依赖

> **仅主控单机需要 Netdata（用作高性能 1 秒精度时序数据库与聚合引擎）；所有新增子节点均无需安装 Netdata。**  
> 同时完整向下兼容传统 Netdata Parent-Child Streaming（例如已有中转/前置节点需要采集 `tunnel.traffic` 实时隧道流量时，可与免 Netdata 子节点混排在同一张画布上）。

| 运行位置 | 组件 | 是否必需 | 作用与资源开销 |
|---|---|---|---|
| **主控机（仅 1 台）** | **Netdata（极简模式）** | **必需** | 仅开启 `dbengine` 时序存储 + `light_probe` + `agent_ingest` 两个轻量 Python 插件，关闭 `ml/health/cloud/ebpf/go.d` 等全部重型模块，仅监听 `127.0.0.1:19999` |
| **主控机** | **Python 3（标准库）** | **必需** | 运行 `backend/probe_api.py`（零 `pip` 依赖）：负责 `/api/v3/data` 透明脱敏、Agent 任务下发与结果接收（`tmpfs` 零盘写）、累计总流量统计与拓扑持久化 |
| **主控机** | **Nginx / Caddy** | **必需** | 托管单文件 `frontend/index.html`，并对 `/api/v3/data`、`/api/probes`、`/api/agent/` 施加白名单、微缓存与限流 |
| **子节点（N 台）** | **Python 3（标准库）** | **必需** | 运行 `agent/topo_agent.py`（~8–10 MiB 内存、零依赖）：纯出站 HTTPS 443 双向通信，**免 Netdata、免 SSH、免开入站端口**，天然支持 NAT 与动态 IP |
| **可选扩展** | **nftables + Netdata 串流** | 可选 | 如需展示单隧道实时速率与不限时间累计流量（`tunnel.traffic`），按 [tunnel_traffic.md](deploy/netdata/tunnel_traffic.md) 上报即可自动识别 |

- **实测整机开销（1 vCPU / 512 MiB 主控 · 4 节点 1 秒轮询 + 30s 增量环形缓冲）**：
  - **主控整机**：稳态 CPU 仅 **3%–5%**（idle 93%–96%），剩余可用内存 **190+ MiB**；
  - **免 Netdata 子节点**：仅 **~8–10 MiB 内存、< 0.5% CPU**（双线程池隔离 TCP/ICMP，防禁 Ping 队头阻塞）。

## 功能特性

- **四层自适应拓扑画布 & 双向流量动画**：支持 `用户（粉色虚线）→ 入口 → 中转 → 落地` 任意多跳 DAG 自动排版、跨列弧线绕行、平滑流线/直角折线切换及全端响应式适配（手机/平板/4K）；拓扑连线光点颜色严格跟随链路健康状态，并与实时入站（正向 `→`）/出站（反向 `←`）流量大小、速度与线宽动态联动，空闲链路自动静默。
- **独立「接入新机器」与「用户端延迟测试」入口**：解锁管理员后顶部直接展示独立快捷按钮；支持免 Netdata 一键命令接入节点、实时查看 Agent 在线心跳、画布拖拽蓝点拉线自动预填测速表单、一键解绑清理与自动对齐排版。
- **自适应基线告警**：每条链路自动基于近 6 小时 P20 物理底噪与抖动（IQR）动态计算正常基线（新链路 15 秒内先以 5 分钟采样自学习，1000 ms 硬熔断），同时支持为单条链路手动指定 `warnMs`/`badMs` 阈值。
- **实时详情抽屉 & 不限时间累计总流量**：点击任意节点或连线滑出详情抽屉，展示近 60 秒均值、TCP 失败率、ICMP 丢包率、可交互历史延迟曲线（30m / 1h / 6h）、每秒自动滚动刷新的实时双向流量走势图，以及跨重启永久保留的**不限时间累计总流量**统计（顶部第 5 张 KPI 卡 + 抽屉明细，管理员支持重置）。
- **生产级公开展板安全加固**：服务端 `/api/v3/data` 透明脱敏（支持 IPv6、带 `.` 任务名与递归兜底，双层封死 `format=json` 与 HPP 参数污染绕过）、Admin 与 Agent 限流桶严格隔离防跨接口清零、递归解包 `ipv4_mapped`/`6to4`/`Teredo`/CGNAT/NAT64 的全套 SSRF 防护、只读 `#cfg=` 分享预览与严格离线快照 CSP。

## 目录结构

```text
netdata-topo-ping/
├── install-parent.sh                    # 主控一键安装脚本（中文向导 · 精简 Netdata + API + Nginx + 前端）
├── agent/
│   ├── topo_agent.py                    # 子节点轻量纯 HTTPS 探针 Agent（免 Netdata / 免 SSH / ~10 MiB）
│   └── install-agent.sh                 # 子节点一键接入与卸载脚本（支持 --uninstall）
├── frontend/
│   └── index.html                       # 单文件零构建原生前端（零外部 CDN 依赖）
├── backend/
│   ├── probe_api.py                     # 探针管理、Agent 下发/上报、累计流量与透明脱敏 API（纯 Python 3 标准库）
│   ├── install.sh                       # 仅注册后端 systemd 服务脚本
│   ├── agents.example.json              # 传统 SSH/本机入口机连接清单示例
│   └── README.md                        # 后端 API 契约与安全机制说明
├── deploy/
│   ├── nginx.example.conf               # 生产级 Nginx 反代配置（白名单、微缓存、/api/agent/、ssl_reject_handshake）
│   ├── cloudflare-realip.sh             # 一键同步 Cloudflare 官方回源 IP 与防源站绕过配置
│   ├── netdata-port-guard.nft.example   # 独立 nftables 规则：锁死 19999 端口仅本机与指定子机可连
│   └── netdata/
│       ├── minimal-parent.example.conf  # 主节点极简低占用配置（单层库 + 8MiB 缓存 + 127.0.0.1 绑定）
│       ├── minimal-child.example.conf   # 可选：传统 Netdata 子机极简串流配置（mode=ram + mode=none + 图表过滤）
│       ├── light-probe-plugin.py        # 零派生轻量双栈 TCP/ICMP 插件（替代主节点重型 go.d.plugin）
│       ├── agent-ingest-plugin.py       # 主控 Netdata 接收插件（将 HTTPS Agent 上报数据写入 dbengine）
│       ├── parent-acl.example.conf      # Netdata 主节点 [web] ACL 与子机 stream.conf 过滤模板
│       ├── portcheck.example.conf       # Netdata go.d/portcheck.conf 示例
│       ├── ping.example.conf            # Netdata go.d/ping.conf 示例
│       └── tunnel_traffic.md            # 可选：tunnel.traffic 单隧道双向流量上报规范
├── tests/                               # 后端安全/并发单测（test_backend.py）与前端校验（test_frontend.mjs）
├── demo/
│   └── preview_server.js                # 零依赖本地演示服务器
└── docs/
    └── preview.png                      # 界面预览图
```

## 快速体验（无需安装 Netdata）

```bash
node demo/preview_server.js
# 浏览器打开 http://127.0.0.1:8080 （演示管理口令：demo123）
```

## 进阶：手动部署与传统 Netdata 串流兼容

如果你已有运行中的 Netdata 或希望在入口机同步采集 `tunnel.traffic` 实时流量，可参考以下方式按需组合：

1. **极简 Netdata 配置模板**：见 [minimal-parent.example.conf](deploy/netdata/minimal-parent.example.conf) 与 [minimal-child.example.conf](deploy/netdata/minimal-child.example.conf)；传统串流子机建议走 VPC 内网 / WireGuard / `:SSL` 加密通道，并在 `stream.conf` 仅放行 `send charts matching = portcheck_* ping_* tunnel.*`（可削减约 85% 带宽与解析 CPU）。
2. **Nginx 反代模板**：完整生产配置见 [deploy/nginx.example.conf](deploy/nginx.example.conf)，覆盖 `/api/v3/data`（严格 `contexts`/`after`/`points`/`format=json2` 白名单与微缓存）、`/api/probes/meta`、`/api/probes` 与 `/api/agent/`。
3. **传统 SSH 入口机迁移**：若仍使用 `agents.json` 管理 SSH 入口机，换机后修改 IP 执行 `python3 /opt/netdata-topo-api/probe_api.py --sync <agent_id>` 即可一键恢复受管探测。详细 API 文档见 [backend/README.md](backend/README.md)。

## 公开展示安全加固（推荐）

将监控面板公开展示给游客浏览时，一键脚本与模板默认内置了以下多层纵深防御：

1. **全链路透明脱敏（防 F12 泄露真实 IP / 落地域名 / 业务端口）**：`/api/v3/data` 由 `probe_api.py` 转发，双层拒绝非 `json2` 格式、HPP 同名参数与 `%` 编码键名；自动将 `portcheck` 端口重写为 `port_0`、`ping` 目标（含 IPv6 与带 `.` 任务名）重写为 `_target`，且 Pull-Agent 上报落盘本身不携带真实 IP/端口；内建 `LifoQueue` Keep-Alive 连接池与 `result.data` 数值矩阵零解析旁路。
2. **严格权限与限流隔离**：游客界面隐藏编辑与导出快照，写接口强制 `hmac.compare_digest` 字节比对；Admin 与 Pull-Agent 拥有独立限流桶（`("admin", ip)` / `("agent", ip)`，仅对回环对端采信 `X-Real-IP`），每个 Agent 仅存 SHA-256 哈希且严格校验只能上报自己名下的探测键。
3. **纵深 SSRF 与本地权限防护**：后端与探针均默认拒绝私网、回环、链路本地、CGNAT、NAT64 及递归解包后的 `ipv4_mapped`/`6to4`/`Teredo` 地址（探测内网/VPN 时按需设 `BLOCK_PRIVATE_IPS=0`）；子节点以无登录低权限系统用户运行，且 `ping_group_range` 合并放行不收窄宿主机已有权限。
4. **锁死源站与 Netdata 原生端口**：主控 Netdata 默认仅绑定 `127.0.0.1:19999`；接入 Cloudflare 时运行 [deploy/cloudflare-realip.sh](deploy/cloudflare-realip.sh) 同步官方回源 IP 段，并开启 `ssl_reject_handshake on` 与非 CF 来源 `444` 丢弃；公网接入子节点前务必开启 HTTPS（Cloudflare 代理或 Certbot）。

## 自动化测试

```bash
python3 -m unittest discover -s tests -v
node tests/test_frontend.mjs
```

## License

[MIT](LICENSE)
