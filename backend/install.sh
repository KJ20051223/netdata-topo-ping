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

if [[ ! -f "${DATA_DIR}/agents.json" ]]; then
  cp "${SCRIPT_DIR}/agents.example.json" "${DATA_DIR}/agents.json"
fi

if [[ ! -f "${DATA_DIR}/probes.json" ]]; then
  echo "[]" > "${DATA_DIR}/probes.json"
fi
chmod 600 "${DATA_DIR}/agents.json" "${DATA_DIR}/probes.json"

cat > "${APP_DIR}/env" <<EOF
ADMIN_TOKEN=${TOKEN}
TOPO_DATA_DIR=${DATA_DIR}
LISTEN_HOST=127.0.0.1
LISTEN_PORT=${PORT}
SSH_TIMEOUT=60
EOF
chmod 600 "${APP_DIR}/env"

cat > "/etc/systemd/system/${SERVICE}.service" <<EOF
[Unit]
Description=Netdata Topo Ping Probe Manager API
After=network.target

[Service]
Type=simple
Environment=MALLOC_ARENA_MAX=1
EnvironmentFile=${APP_DIR}/env
ExecStart=/usr/bin/python3 ${APP_DIR}/probe_api.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now "${SERVICE}"

cat <<EOF

================ Install Complete ================
Service  : systemctl status ${SERVICE}
Listen   : http://127.0.0.1:${PORT}
Token    : ${TOKEN}  (saved in ${APP_DIR}/env)
Agents   : ${DATA_DIR}/agents.json

Add to your Nginx server block (before location /):

  location ^~ /api/probes {
      proxy_pass http://127.0.0.1:${PORT};
      proxy_set_header Host \$host;
      proxy_set_header X-Real-IP \$remote_addr;
  }

Restore probes after replacing an entry node:
  python3 ${APP_DIR}/probe_api.py --sync entry-a
==================================================
EOF
