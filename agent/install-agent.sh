#!/usr/bin/env bash
set -euo pipefail

# One-click child probe agent installer (zero Netdata, zero SSH, pure HTTPS)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/KJ20051223/netdata-topo-ping/main/agent/install-agent.sh \
#     | sudo bash -s -- --url https://ping.example.com --id ag-xxxxxx --token <AGENT_TOKEN>

PARENT_URL=""
AGENT_ID=""
AGENT_TOKEN=""
REPO_RAW="${REPO_RAW:-https://raw.githubusercontent.com/KJ20051223/netdata-topo-ping/main}"
APP_DIR="/opt/netdata-topo-agent"
SVC="netdata-topo-agent"
USER_NAME="ndtopo-agent"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --url) PARENT_URL="${2:-}"; shift 2 ;;
    --id) AGENT_ID="${2:-}"; shift 2 ;;
    --token) AGENT_TOKEN="${2:-}"; shift 2 ;;
    --uninstall)
      systemctl disable --now "${SVC}" 2>/dev/null || true
      rm -rf "/etc/systemd/system/${SVC}.service" "${APP_DIR}" /etc/sysctl.d/99-netdata-topo-agent.conf
      systemctl daemon-reload
      echo "[OK] ${SVC} uninstalled."
      exit 0 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

[[ $EUID -eq 0 ]] || { echo "Please run as root (sudo)." >&2; exit 1; }
[[ -n "${PARENT_URL}" && -n "${AGENT_ID}" && -n "${AGENT_TOKEN}" ]] || {
  echo "Usage: $0 --url <https://parent-domain> --id <agent-id> --token <agent-token>" >&2
  exit 2
}
[[ "${PARENT_URL}" =~ ^https?://[^[:space:]\"\']+$ ]] || { echo "Invalid --url format." >&2; exit 2; }
[[ "${AGENT_ID}" =~ ^[A-Za-z0-9_-]{2,40}$ ]] || { echo "Invalid --id format." >&2; exit 2; }
[[ "${AGENT_TOKEN}" =~ ^[A-Za-z0-9_-]{16,128}$ ]] || { echo "Invalid --token format." >&2; exit 2; }
if [[ "${PARENT_URL}" == http://* ]]; then
  echo "[WARN] Connecting over plaintext HTTP; use HTTPS in production to protect tokens & probe targets." >&2
fi
command -v python3 >/dev/null 2>&1 || { echo "python3 is required." >&2; exit 1; }

id -u "${USER_NAME}" >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin -M "${USER_NAME}"
AGENT_GID="$(id -g "${USER_NAME}")"
mkdir -p "${APP_DIR}"

SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
if [[ -n "${SCRIPT_DIR}" && -f "${SCRIPT_DIR}/topo_agent.py" ]]; then
  cp "${SCRIPT_DIR}/topo_agent.py" "${APP_DIR}/topo_agent.py"
else
  curl -fsSL "${REPO_RAW}/agent/topo_agent.py" -o "${APP_DIR}/topo_agent.py"
fi
chmod 755 "${APP_DIR}/topo_agent.py"

(
  umask 077
  cat > "${APP_DIR}/env" <<EOF
TOPO_PARENT_URL="${PARENT_URL%/}"
TOPO_AGENT_ID="${AGENT_ID}"
TOPO_AGENT_TOKEN="${AGENT_TOKEN}"
BLOCK_PRIVATE_IPS="1"
EOF
)
chown -R "${USER_NAME}:${USER_NAME}" "${APP_DIR}"
chmod 600 "${APP_DIR}/env"

# Allow unprivileged SOCK_DGRAM ICMP for the agent group without narrowing an existing range
read -r CUR_LO CUR_HI < /proc/sys/net/ipv4/ping_group_range 2>/dev/null || { CUR_LO=1; CUR_HI=0; }
if (( CUR_LO > CUR_HI )); then
  PG_LO="${AGENT_GID}"; PG_HI="${AGENT_GID}"
else
  PG_LO=$(( CUR_LO < AGENT_GID ? CUR_LO : AGENT_GID ))
  PG_HI=$(( CUR_HI > AGENT_GID ? CUR_HI : AGENT_GID ))
fi
echo "net.ipv4.ping_group_range = ${PG_LO} ${PG_HI}" > /etc/sysctl.d/99-netdata-topo-agent.conf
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
systemctl enable --now "${SVC}"
sleep 1
systemctl is-active "${SVC}" >/dev/null && echo "[OK] ${SVC} (${AGENT_ID}) is running and connected to ${PARENT_URL%/}"
