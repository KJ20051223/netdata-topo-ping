# Netdata Topo Ping

面向多跳转发、跨境专线与软路由场景的 **实时网络拓扑延迟 + 双向流量可视化监控面板**。

采用 **「主控单机极简 Netdata 时序底座 + 子节点免 Netdata 通用轻量 Agent（Linux / OpenWrt）+ 单文件零构建前端」** 架构：主控一条命令部署，Linux 服务器与 OpenWrt 软路由均免装 Netdata、免开入站端口、免配 SSH，粘贴一条命令 3 秒上画布；网页内即可自由编排页面组件、拖拽节点连线、管理探针与查看全链路端到端延迟。

![Preview](docs/preview.png)

## ✨ 新版本核心亮点

- **页面自由编排与组件显隐**：管理员点击顶栏 **「页面排版」** 即可进入所见即所得排版模式——6 大页面模块（顶部遥测栏、状态条、筛选条、拓扑画布整体、探测明细、页脚）支持整块拖拽 / `↑↓` 调序与一键显隐；内置 **默认全览 / 极简全宽画布 / 纯延迟视图** 三套预设；支持颗粒度开关顶部 5 项 KPI（自动重算列宽）及画布右侧线路栏/图例/提示，并持久同步给所有访客。
- **Linux + OpenWrt 通用免 Netdata 子节点**：同一条安装命令自动识别 `systemd`（Python 3 零依赖，约 8–10 MiB 内存）或 OpenWrt 软路由 `procd`（纯 `ash` Shell 零额外包，单根证书 TLS 缓存 + WAN 过滤 `O(1)` nftables 哈希表逐链路统计，稳态 CPU `< 1%`）；主控支持跨低频上报周期的连续速率保持（`TRAFFIC_HOLD_SEC`），杜绝实测速率间歇归零与总流量漏计。
- **全链路路线榜 & 静态参考延迟（`staticMs`）**：右侧「线路」栏与手机端三页签自动汇总所有端到端多跳路径并按总延迟排序；支持为无探针的过境/用户虚拟节点配置静态连线与可选参考延迟 `staticMs`，自动计入整条链路总延迟对比。
- **原地可视化运维**：主控本机（`parent`）开箱即用无需重复安装 Agent；支持在画布拉线或连线编辑框内直接修改任意跳的发包机、TCP/ICMP 模式、目标地址与端口，支持一键互换连线方向（`⇄`）、内网 IP 探测开关（IEPL/IX/Tailscale/局域网自动同步至全部子机）以及活跃明细卡片拖拽 / `‹ ›` 排序。
- **全端自适应 & 极小屏专项优化**：桌面端基于节点实际坐标紧包围盒精准缩放（无拖拽合列空白）；手机极小屏（`≤ 680px`）自动切换为紧凑竖向节点卡片、双行窄延迟/速率胶囊与单行折叠遥测条（保留累计总流量），并支持 **深海暗色 / 海岸浅色** 双主题。
- **公开展示纵深安全**：`/api/v3/data` 透明脱敏（屏蔽真实 IP/域名/端口）、Admin 与 Agent 限流桶隔离、全链路 SSRF 防护、只读 `#cfg=` 分享与严格离线快照 CSP。

## ⚡ 一键部署

### 1. 主控机一键安装（Debian / Ubuntu）

一条命令自动完成极简 Netdata 底座（仅监听 `127.0.0.1`）、单文件前端、脱敏与 Agent 管理 API（`/api/probes` + `/api/agent/`）以及安全加固 Nginx 的安装与自启：

```bash
curl -fsSL https://raw.githubusercontent.com/KJ20051223/netdata-topo-ping/main/install-parent.sh | sudo bash
```

- **中文交互向导**：直接连按回车默认「纯 IP + 80 端口」；选 `2` 可绑定域名并可选用 `certbot` 自动申请 Let's Encrypt HTTPS 证书。
- **非交互参数**：`--domain ping.example.com --port 80 --api-port 6367 --ssl`（或 `-y` 一键默认纯 IP）。
- **查看自动生成的管理员口令**：
  ```bash
  sudo grep ADMIN_TOKEN /opt/netdata-topo-api/env
  ```
- **主控本机无需重复装 Agent**：主控安装完成后已自带轻量探测插件与内置 `parent`（主控本机）发包身份；直接在网页 **「节点编排」** 添加主控节点，并在 **「延迟探测」** 中选择「主控本机」发包即可上画布。

### 2. 子节点通用一键接入（Linux + OpenWrt 软路由）

1. 打开主控网页 → 点击右上角 **「🔒 管理员」** 输入口令解锁；
2. 点击顶部 **「+ 接入新机器」** → 填机器名、国旗、角色（勾选「上报实时接口流量」可自动附带 `--iface auto`）→ 复制命令在目标机器执行一次即可：
   ```bash
   curl -fsSL https://raw.githubusercontent.com/KJ20051223/netdata-topo-ping/main/agent/install-agent.sh \
     | sh -s -- --url 'https://你的主控地址' --id 'ag-xxxxxx' --token '<AGENT_TOKEN>' --iface auto
   ```
   - **自动识别系统**：普通 Linux 注册 `systemd` + `topo_agent.py`（免 Netdata、~10 MiB 内存）；OpenWrt / 无 `systemd` 路由器自动安装纯 Shell `procd` 服务 `topo_agent_openwrt.sh`（零额外软件包，支持 WAN `O(1)` nftables 逐链路统计）。
   - **一键卸载**：追加 `--uninstall` 参数即可彻底清理服务与配置。
3. 几秒后节点自动亮起 **`● 在线`** 并出现在画布：
   - **画布拖拽拉线**：开启 **「画布拖拽编辑」**，拖动节点右侧蓝点连向任意目标节点，或在连线弹窗直接修改探测方式/目标/端口；
   - **延迟探测 / 静态连线**：点击 **「+ 用户端延迟测试」** 或 **「探针与配置」→「延迟探测 / 链路归属」** 随时增删改 `仅 TCP（防禁 Ping）`、`TCP + ICMP`、`仅 ICMP` 探测，或添加带参考延迟 `staticMs` 的展示连线；所有子机数秒内自动热同步。

> **给 AI 的一句话部署提示词**：  
> 请克隆 https://github.com/KJ20051223/netdata-topo-ping 并阅读 README.md，结合当前服务器环境帮我运行或适配 `install-parent.sh` 部署主控（保留极简 Netdata 底座与安全加固 Nginx），完成后验证 `/api/v3/data` 与 `/api/probes/meta` 正常返回，并将访问地址与查看 `ADMIN_TOKEN` 的命令告诉我（切勿明文输出口令）。

## 🧩 核心功能详解

- **四层自适应拓扑画布 & 双向流量光点**：支持 `用户（粉色虚线）→ 入口 → 中转 → 落地` 任意多跳 DAG 排版、跨列弧线避让、平滑流线/直角折线切换及全端响应式适配（手机/平板/笔记本/4K）。连线光点颜色跟随健康状态，正向（`→` 入站）/ 反向（`←` 出站）光点速度、大小与线宽随实时速率动态联动，空闲链路自动静默。
- **页面自由编排与组件显隐（所见即所得）**：
  - 点击顶栏 **「页面排版」**（或 **「探针与配置」→「页面排版」**），可直接拖拽或点 `↑↓` 调整 **顶部遥测指标栏 / 链路状态汇总条 / 视图快捷筛选条 / 拓扑画布（整体）/ 活跃探测明细 / 底部规则说明** 的上下顺序，或一键隐藏任意模块（悬浮栏即时提供 `+ 恢复` 胶囊）。
  - 支持单选显隐顶部 5 项 KPI（`在线探针 / 总入站速率 / 总出站速率 / 异常链路 / 累计总流量`），以及画布内 `右侧线路栏`（隐藏即 100% 全宽画布）、`图例`、`左上角提示`。所有排版通过 `settings.pageLayout` 落盘，自动对全体访客生效。
- **端到端全链路路线榜 & 静态参考延迟（`staticMs`）**：右侧「线路」侧边栏（手机端独立「线路」页签）自动枚举所有多跳路径，按总延迟升序排列并高亮最快路线；对于不便安装 Agent 的过境/本地用户节点，可为静态连线填入参考延迟 `staticMs`，实时并入端到端总延迟与排序对比。
- **自适应基线告警 & 实时详情抽屉**：每条链路按近 6 小时 P20 物理底噪与正常抖动（IQR）动态计算正常基线（新链路 15 秒内先以 5 分钟采样自学习，1000 ms 硬熔断），亦可单独设置 `warnMs`/`badMs`。点击节点或连线滑出详情抽屉，查看近 60 秒均值、TCP 失败率、ICMP 丢包率、30m/1h/6h 可交互走势图、实时双向流量曲线与跨重启持久保留的**不限时间累计总流量**。
- **内网 IP 探测可控开关**：默认严格拦截私网地址防 SSRF；在 **「探针与配置」→「发布与备份」** 中可一键开启 **「允许探测内网 IP（IEPL / IX / Tailscale / 局域网）」**，通过 `/api/probes/settings` 自动同步到主控与全部 Pull-Agent，同时仍永久拦截 `127.x`、`::1`、`169.254.169.254` 云元数据、组播与 NAT64。

## 🏗️ 架构与资源开销

> **仅主控单机需要 Netdata（用作高性能时序库与聚合引擎）；所有新增 Linux / OpenWrt 子节点均无需安装 Netdata。**  
> 同时完整向下兼容传统 Netdata Parent-Child Streaming，可与免 Netdata 子节点混排在同一张画布上。

| 运行位置 | 组件 | 必需 | 作用与实测开销 |
|---|---|---|---|
| **主控机（仅 1 台）** | **Netdata（极简模式）** | 是 | 仅保留 `dbengine` + `light_probe` + `agent_ingest`，关闭 `ml/health/cloud/ebpf/go.d` 等重型模块，仅监听 `127.0.0.1` |
| **主控机** | **Python 3（标准库）** | 是 | 运行 `backend/probe_api.py`（零 `pip` 依赖）：`/api/v3/data` 透明脱敏、Agent 下发与接收（`tmpfs` 零盘写）、累计总流量与拓扑/页面排版持久化 |
| **主控机** | **Nginx / Caddy** | 是 | 托管单文件 `frontend/index.html`，并对 `/api/v3/data`、`/api/probes`、`/api/agent/` 施加白名单、微缓存与限流 |
| **Linux 子节点** | **Python 3（标准库）** | 按需 | `agent/topo_agent.py`（~8–10 MiB 内存、`< 0.5%` CPU）：双线程池隔离 TCP/ICMP，纯出站 HTTPS 443，天然穿透 NAT 与动态 IP |
| **OpenWrt / 软路由** | **原生 `ash` Shell** | 按需 | `agent/topo_agent_openwrt.sh`（零额外软件包、`< 1%` CPU）：单根证书 TLS 缓存 + WAN 过滤 `O(1)` nftables 哈希表逐链路计数，自动感知 WAN 口切换 |
| **可选扩展** | **nftables + 串流** | 可选 | 如需展示传统中转机单隧道速率（`tunnel.traffic`），按 [tunnel_traffic.md](deploy/netdata/tunnel_traffic.md) 上报即可自动识别 |

- **实测开销**：1 vCPU / 512 MiB 主控稳态 CPU 仅 **3%–5%**、剩余可用内存 **190+ MiB**；OpenWrt 软路由稳态 **99% idle**（load ~`0.1–0.2`）。

## 📁 目录结构

```text
netdata-topo-ping/
├── install-parent.sh                    # 主控一键安装脚本（中文向导 · 极简 Netdata + API + Nginx + 前端）
├── agent/
│   ├── install-agent.sh                 # Linux + OpenWrt 通用子节点一键接入与卸载脚本（支持 --iface / --uninstall）
│   ├── topo_agent.py                    # Linux 轻量纯 HTTPS 探针与网卡流量 Agent（免 Netdata / ~10 MiB）
│   └── topo_agent_openwrt.sh            # OpenWrt 软路由零依赖 Shell Agent（单根 CA 缓存 + nftables 逐链路统计）
├── frontend/
│   └── index.html                       # 单文件零构建原生前端（拓扑画布 + 页面自由排版 + 双主题 + 移动端适配）
├── backend/
│   ├── probe_api.py                     # 探针与 Agent 管理、拓扑/排版持久化、累计总流量与透明脱敏 API（纯标准库）
│   ├── install.sh                       # 仅注册后端 systemd 服务脚本
│   ├── agents.example.json              # 传统 SSH / 本机入口机连接清单示例
│   └── README.md                        # 后端 API 契约与安全机制说明
├── deploy/
│   ├── nginx.example.conf               # 生产级 Nginx 反代配置（白名单、微缓存、/api/agent/、ssl_reject_handshake）
│   ├── cloudflare-realip.sh             # 一键同步 Cloudflare 官方回源 IP 与防源站绕过配置
│   ├── netdata-port-guard.nft.example   # 独立 nftables 规则：锁死 Netdata 端口仅本机与指定子机可连
│   └── netdata/
│       ├── minimal-parent.example.conf  # 主节点极简低占用 Netdata 配置
│       ├── minimal-child.example.conf   # 可选：传统 Netdata 子机极简串流配置
│       ├── light-probe-plugin.py        # 零派生轻量双栈 TCP/ICMP 插件（替代重型 go.d.plugin）
│       ├── agent-ingest-plugin.py       # 主控 Netdata 接收插件（含跨周期流量保持 TRAFFIC_HOLD_SEC）
│       ├── parent-acl.example.conf      # Netdata 主节点 ACL 与子机 stream.conf 过滤模板
│       ├── portcheck.example.conf       # Netdata go.d/portcheck.conf 示例
│       ├── ping.example.conf            # Netdata go.d/ping.conf 示例
│       └── tunnel_traffic.md            # 可选：tunnel.traffic 单隧道双向流量上报规范
├── tests/
│   ├── test_backend.py                  # 后端安全、SSRF、脱敏、排版校验与插件发射单元测试
│   └── test_frontend.mjs                # 前端 JS 语法校验、回归断言与演示服务端到端测试
├── demo/
│   └── preview_server.js                # 零依赖本地演示服务器
├── .github/workflows/ci.yml             # GitHub Actions 自动化测试流水线
└── docs/
    └── preview.png                      # 界面预览图
```

## 🚀 快速体验与自动化测试

无需安装 Netdata 即可在本地体验完整前端与页面编排功能：

```bash
node demo/preview_server.js
# 浏览器打开 http://127.0.0.1:8080 （演示管理员口令：demo123）
```

运行全套前后端自动化测试：

```bash
python3 -m unittest discover -s tests -v
node tests/test_frontend.mjs
```

## 🛡️ 公开展示安全加固

将面板公开展示给游客浏览时，一键脚本与模板默认内置多层纵深防御：

1. **全链路透明脱敏（防 F12 泄露真实 IP / 落地域名 / 端口）**：`/api/v3/data` 经由 `probe_api.py` 转发，双层拒绝非 `json2` 格式、HPP 同名参数与编码绕过；自动重写 `portcheck` 端口为 `port_0`、`ping` 目标（含 IPv6 与带 `.` 任务名）为 `_target`，并内建 `LifoQueue` 连接池与数值矩阵零解析旁路。
2. **严格权限与限流隔离**：游客界面默认隐藏管理与快照导出；写接口强制 `hmac.compare_digest` 比对；Admin 与 Pull-Agent 拥有独立限流桶，Agent 仅存 SHA-256 Token 哈希且只能写入自己名下的探测键；`pageLayout` 与拓扑配置均经服务端严格白名单清洗。
3. **可控 SSRF 与低权限运行**：默认拒绝私网、回环、链路本地、CGNAT、NAT64 及递归解包后的 `ipv4_mapped` / `6to4` / `Teredo` 地址；按需在前端开启「允许探测内网 IP」时仍永久封禁 `127.x` 与 `169.254` 云元数据。Linux 子节点以无登录低权限系统用户运行。
4. **锁死源站与原生端口**：主控 Netdata 默认仅绑定 `127.0.0.1`；接入 Cloudflare 时运行 [deploy/cloudflare-realip.sh](deploy/cloudflare-realip.sh) 同步回源 IP 段，并启用 `ssl_reject_handshake on` 与非 CF 来源 `444` 丢弃。

## 🔧 进阶：手动部署与传统 Netdata 串流兼容

- **极简 Netdata 模板**：参考 [minimal-parent.example.conf](deploy/netdata/minimal-parent.example.conf) 与 [minimal-child.example.conf](deploy/netdata/minimal-child.example.conf)；传统串流子机建议走内网 / WireGuard / `:SSL`，并在 `stream.conf` 仅放行 `portcheck_* ping_* tunnel.*`（可减少约 85% 带宽与解析开销）。
- **Nginx 反代模板**：完整生产配置见 [deploy/nginx.example.conf](deploy/nginx.example.conf)，涵盖微缓存、白名单与限流。
- **后端 API 契约与传统 SSH 入口机迁移**：详见 [backend/README.md](backend/README.md)。

## License

[MIT](LICENSE)
