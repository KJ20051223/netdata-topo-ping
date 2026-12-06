# Optional: Per-Tunnel Real-Time Traffic (`tunnel.traffic`)

本前端可选读取 Netdata 的 `tunnel.traffic` 上下文，在**节点卡片右下角**和**服务器连线胶囊**上展示实时速率，并在详情抽屉内绘制入站/出站双向曲线（最左侧 `用户 → 入口` 粉色虚线始终保持仅展示延迟）。

## 约定的 Netdata 图表格式
- **Context**: `tunnel.traffic`
- **Chart ID**: `tunnel.<tunnel_name>`（例如 `tunnel.link-hk`、`tunnel.link-sg`）
- **Dimensions**: `in`（入站）和 `out`（出站），均为正数
- **Units**: `kilobits/s`
- **Multi-host streaming**: 通过 Netdata Parent-Child 串流汇聚到主节点后，`/api/v3/data?contexts=tunnel.traffic&group_by=instance,dimension&...` 会在 `summary.nodes`（数组 `{mg, nm}`）与 `view.dimensions.names` 中提供机器 GUID 到主机名的映射，前端自动解析并与节点/连线匹配。

## 常见采集方式（端口转发场景，如 Realm / Gost / Haproxy）
1. 在入口机建立独立的只计数 `nftables` 表（例如 `table inet tunnel_acct`，默认 `policy accept`，不干扰现有转发规则）：
   - `input` 链统计 `tcp/udp dport <转发端口>` 字节数作为 `in`
   - `output` 链统计 `tcp/udp sport <转发端口>` 字节数作为 `out`
2. 编写一个轻量 Netdata `charts.d` 插件定期读取 `nft -j list table inet tunnel_acct` 的字节增量，乘 `8 / 1000` 换算为 `kilobits/s` 输出至 `tunnel.<name>` 图表。
3. 在 Nginx 白名单中放行 `tunnel.traffic` 后，前端会自动识别并展示，无需修改任何前端代码。
