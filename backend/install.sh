#!/usr/bin/env bash
set -euo pipefail

APP_DIR="/opt/netdata-topo-api"
DATA_DIR="${APP_DIR}/data"
SERVICE="netdata-topo-api"
PORT="${LISTEN_PORT:-6367}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root: sudo bash install.sh" >&2
  exit 1
fi

command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }

TOKEN="${ADMIN_TOKEN:-}"
if [[ -z "${TOKEN}" ]]; then
  TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
fi

mkdir -p "${APP_DIR}" "${DATA_DIR}"
cp "${SCRIPT_DIR}/probe_api.py" "${APP_DIR}/probe_api.py"
chmod 755 "${APP_DIR}/probe_api.py"

(
  umask 077
  if [[ ! -f "${DATA_DIR}/agents.json" ]]; then
    install -m 600 "${SCRIPT_DIR}/agents.example.json" "${DATA_DIR}/agents.json"
  fi
  if [[ ! -f "${DATA_DIR}/probes.json" ]]; then
    printf '[]\n' > "${DATA_DIR}/probes.json"
  fi
  cat > "${APP_DIR}/env" <<EOF
ADMIN_TOKEN="${TOKEN}"
TOPO_DATA_DIR="${DATA_DIR}"
LISTEN_HOST="127.0.0.1"
LISTEN_PORT="${PORT}"
NETDATA_URL="${NETDATA_URL:-http://127.0.0.1:19999}"
SSH_TIMEOUT="60"
EOF
)
chmod 600 "${APP_DIR}/env" "${DATA_DIR}/agents.json" "${DATA_DIR}/probes.json"

cat > "/etc/systemd/system/${SERVICE}.service" <<EOF
[Unit]
Description=Netdata Topo Ping Probe Manager API
After=network.target

[Service]
Type=simple
# Recommended for least privilege:
#   1) useradd -r -s /usr/sbin/nologin netdata-topo && chown -R netdata-topo:netdata "${DATA_DIR}"
#   2) Grant narrow sudoers/group permission for /etc/netdata/go.d & reloading Netdata plugin
#   3) Uncomment User=netdata-topo below
# User=netdata-topo
Environment=MALLOC_ARENA_MAX=1
EnvironmentFile=${APP_DIR}/env
ExecStart=/usr/bin/python3 ${APP_DIR}/probe_api.py
Restart=always
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=${DATA_DIR} /etc/netdata/go.d

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now "${SERVICE}"

cat <<EOF

================ Install Complete ================
Service  : systemctl status ${SERVICE}
Listen   : http://127.0.0.1:${PORT}
Token    : saved in ${APP_DIR}/env (chmod 600; run 'grep ADMIN_TOKEN ${APP_DIR}/env' on server)
Agents   : ${DATA_DIR}/agents.json

Configure Nginx using deploy/nginx.example.conf so ALL 3 routes proxy through 127.0.0.1:${PORT}:
  - location = /api/v3/data      (transparent IP/domain/port scrubbing + microcache)
  - location = /api/probes/meta  (sanitized public metadata & all-time traffic totals)
  - location ^~ /api/probes      (admin-only probe & topology management)

Restore probes after replacing an entry node:
  python3 ${APP_DIR}/probe_api.py --sync entry-a
==================================================
EOF
