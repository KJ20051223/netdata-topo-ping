#!/bin/sh
set -eu

# Universal one-click child probe agent installer (Linux systemd + OpenWrt procd)
# Zero Netdata, zero SSH, pure HTTPS (supports optional --iface auto for live speed)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/KJ20051223/netdata-topo-ping/main/agent/install-agent.sh \
#     | sh -s -- --url 'https://ping.example.com' --id 'ag-xxxxxx' --token '<TOKEN>' --iface auto

PARENT_URL=""
AGENT_ID=""
AGENT_TOKEN=""
TRAFFIC_IFACE=""
UNINSTALL="0"
REPO_RAW="${REPO_RAW:-https://raw.githubusercontent.com/KJ20051223/netdata-topo-ping/main}"
SVC="netdata-topo-agent"

while [ $# -gt 0 ]; do
  case "$1" in
    --url) PARENT_URL="${2:-}"; shift 2 ;;
    --id) AGENT_ID="${2:-}"; shift 2 ;;
    --token) AGENT_TOKEN="${2:-}"; shift 2 ;;
    --iface) TRAFFIC_IFACE="${2:-}"; shift 2 ;;
    --uninstall) UNINSTALL="1"; shift ;;
    *) echo "未知参数：$1" >&2; exit 2 ;;
  esac
done

[ "$(id -u)" -eq 0 ] || { echo "请使用 root 权限（或在 sh 前加 sudo）运行本脚本。" >&2; exit 1; }

IS_OPENWRT="0"
if [ -f /etc/openwrt_release ] || ! command -v systemctl >/dev/null 2>&1; then
  IS_OPENWRT="1"
fi

if [ "$UNINSTALL" = "1" ]; then
  if [ "$IS_OPENWRT" = "1" ]; then
    /etc/init.d/"${SVC}" stop 2>/dev/null || true
    /etc/init.d/"${SVC}" disable 2>/dev/null || true
    rm -rf /etc/init.d/"${SVC}" /usr/bin/"${SVC}".sh /etc/"${SVC}".conf /tmp/"${SVC}"
  else
    systemctl disable --now "${SVC}" 2>/dev/null || true
    rm -rf /etc/systemd/system/"${SVC}".service /opt/"${SVC}" /etc/sysctl.d/99-"${SVC}".conf
    systemctl daemon-reload 2>/dev/null || true
  fi
  echo "[完成] 已卸载 ${SVC} 子节点服务。"
  exit 0
fi

[ -n "$PARENT_URL" ] && [ -n "$AGENT_ID" ] && [ -n "$AGENT_TOKEN" ] || {
  echo "用法：$0 --url <https://主控地址> --id <节点ID> --token <节点Token> [--iface auto]" >&2; exit 2;
}
printf '%s\n' "$PARENT_URL" | grep -Eq '^https?://[^[:space:]"'\'']+$' || { echo "--url 格式无效。" >&2; exit 2; }
printf '%s\n' "$AGENT_ID" | grep -Eq '^[A-Za-z0-9_-]{2,40}$' || { echo "--id 格式无效。" >&2; exit 2; }
printf '%s\n' "$AGENT_TOKEN" | grep -Eq '^[A-Za-z0-9_-]{16,128}$' || { echo "--token 格式无效。" >&2; exit 2; }
if [ -n "$TRAFFIC_IFACE" ]; then
  printf '%s\n' "$TRAFFIC_IFACE" | grep -Eq '^[A-Za-z0-9_.:-]{1,32}$' || { echo "--iface 格式无效。" >&2; exit 2; }
fi
case "$PARENT_URL" in http://*) echo "[安全提示] 当前通过明文 HTTP 连接主控，生产环境建议开启 HTTPS。" >&2 ;; esac
PARENT_URL="${PARENT_URL%/}"

if [ "$IS_OPENWRT" = "1" ]; then
  echo "[OpenWrt] 检测到 OpenWrt/无 systemd 环境，正在安装零依赖轻量 Shell Agent..."
  curl -fsSL "${REPO_RAW}/agent/topo_agent_openwrt.sh" -o "/usr/bin/${SVC}.sh"
  chmod 755 "/usr/bin/${SVC}.sh"
  (
    umask 077
    cat > "/etc/${SVC}.conf" <<EOF
PARENT_URL="${PARENT_URL}"
AGENT_ID="${AGENT_ID}"
AGENT_TOKEN="${AGENT_TOKEN}"
TRAFFIC_IFACE="${TRAFFIC_IFACE}"
PUSH_SEC="5"
POLL_TICKS="12"
EOF
  )
  chmod 600 "/etc/${SVC}.conf"
  cat > "/etc/init.d/${SVC}" <<EOF
#!/bin/sh /etc/rc.common
START=99
STOP=10
USE_PROCD=1

start_service() {
  procd_open_instance
  procd_set_param command /usr/bin/${SVC}.sh /etc/${SVC}.conf
  procd_set_param nice 10
  procd_set_param respawn 3600 5 0
  procd_set_param stdout 0
  procd_set_param stderr 1
  procd_close_instance
}
EOF
  chmod 755 "/etc/init.d/${SVC}"
  "/etc/init.d/${SVC}" enable
  "/etc/init.d/${SVC}" restart
  echo "[完成] OpenWrt 子节点 ${AGENT_ID} 已启动并连接到主控：${PARENT_URL}"
  exit 0
fi

command -v python3 >/dev/null 2>&1 || { echo "未找到 python3，请先安装 python3。" >&2; exit 1; }
APP_DIR="/opt/${SVC}"
USER_NAME="ndtopo-agent"
id -u "${USER_NAME}" >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin -M "${USER_NAME}"
AGENT_GID="$(id -g "${USER_NAME}")"
mkdir -p "${APP_DIR}"
curl -fsSL "${REPO_RAW}/agent/topo_agent.py" -o "${APP_DIR}/topo_agent.py"
chmod 755 "${APP_DIR}/topo_agent.py"

(
  umask 077
  cat > "${APP_DIR}/env" <<EOF
TOPO_PARENT_URL="${PARENT_URL}"
TOPO_AGENT_ID="${AGENT_ID}"
TOPO_AGENT_TOKEN="${AGENT_TOKEN}"
TOPO_TRAFFIC_IFACE="${TRAFFIC_IFACE}"
BLOCK_PRIVATE_IPS="1"
EOF
)
chown -R "${USER_NAME}:${USER_NAME}" "${APP_DIR}"
chmod 600 "${APP_DIR}/env"

CUR_LO=1; CUR_HI=0
if [ -r /proc/sys/net/ipv4/ping_group_range ]; then
  read -r CUR_LO CUR_HI < /proc/sys/net/ipv4/ping_group_range || true
fi
if [ "$CUR_LO" -gt "$CUR_HI" ]; then
  PG_LO="$AGENT_GID"; PG_HI="$AGENT_GID"
else
  PG_LO="$CUR_LO"; [ "$AGENT_GID" -lt "$PG_LO" ] && PG_LO="$AGENT_GID"
  PG_HI="$CUR_HI"; [ "$AGENT_GID" -gt "$PG_HI" ] && PG_HI="$AGENT_GID"
fi
echo "net.ipv4.ping_group_range = ${PG_LO} ${PG_HI}" > "/etc/sysctl.d/99-${SVC}.conf"
sysctl -q -w "net.ipv4.ping_group_range=${PG_LO} ${PG_HI}" 2>/dev/null || true

cat > "/etc/systemd/system/${SVC}.service" <<EOF
[Unit]
Description=Netdata Topo Ping Child Probe Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${USER_NAME}
Group=${USER_NAME}
EnvironmentFile=${APP_DIR}/env
ExecStart=/usr/bin/python3 ${APP_DIR}/topo_agent.py
Restart=always
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
MemoryMax=48M

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "${SVC}"
systemctl restart "${SVC}"
sleep 1
systemctl is-active "${SVC}" >/dev/null && echo "[完成] 子节点 ${AGENT_ID} 已启动并连接到主控：${PARENT_URL}"
