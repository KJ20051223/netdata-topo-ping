#!/usr/bin/env bash
set -euo pipefail

# One-click Parent (Master) Installer for netdata-topo-ping (Debian / Ubuntu)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/KJ20051223/netdata-topo-ping/main/install-parent.sh | sudo bash

DOMAIN="_"
HTTP_PORT="80"
API_PORT="6367"
ENABLE_SSL="0"
NON_INTERACTIVE="0"
REPO_RAW="${REPO_RAW:-https://raw.githubusercontent.com/KJ20051223/netdata-topo-ping/main}"
APP_DIR="/opt/netdata-topo-api"
DATA_DIR="${APP_DIR}/data"
WEB_DIR="/var/www/netdata-topo-ping"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="${2:-_}"; NON_INTERACTIVE="1"; shift 2 ;;
    --port) HTTP_PORT="${2:-80}"; NON_INTERACTIVE="1"; shift 2 ;;
    --api-port) API_PORT="${2:-6367}"; shift 2 ;;
    --ssl) ENABLE_SSL="1"; shift ;;
    -y|--yes|--non-interactive) NON_INTERACTIVE="1"; shift ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

[[ $EUID -eq 0 ]] || { echo "Please run as root (sudo)." >&2; exit 1; }

if [[ "${NON_INTERACTIVE}" == "0" && -r /dev/tty ]]; then
  echo "======================================================"
  echo "  Netdata Topo Ping - 主控一键安装向导"
  echo "======================================================"
  echo "  1) 纯 IP 直接访问（默认，直接回车）"
  echo "  2) 绑定自定义域名（可选自动申请 HTTPS 证书）"
  read -r -p "请选择访问方式 [1/2，默认 1]: " MODE_CHOICE </dev/tty || MODE_CHOICE="1"
  if [[ "${MODE_CHOICE}" == "2" ]]; then
    read -r -p "请输入已解析到本机的域名 (如 ping.example.com): " INPUT_DOM </dev/tty || INPUT_DOM=""
    INPUT_DOM="$(echo "${INPUT_DOM}" | tr -d '[:space:]')"
    if [[ -n "${INPUT_DOM}" ]]; then
      DOMAIN="${INPUT_DOM}"
      read -r -p "是否自动申请 Let's Encrypt HTTPS 证书？(走 CF 代理可填 n) [y/N]: " SSL_ANS </dev/tty || SSL_ANS="n"
      [[ "${SSL_ANS,,}" == "y" || "${SSL_ANS,,}" == "yes" ]] && ENABLE_SSL="1"
    fi
  fi
  if [[ "${ENABLE_SSL}" == "0" ]]; then
    read -r -p "监听端口 [默认 80]: " INPUT_PORT </dev/tty || INPUT_PORT=""
    [[ "${INPUT_PORT}" =~ ^[0-9]{1,5}$ ]] && HTTP_PORT="${INPUT_PORT}"
  fi
fi

[[ "${DOMAIN}" =~ ^(_|[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)$ ]] || { echo "Invalid domain: ${DOMAIN}" >&2; exit 2; }
[[ "${HTTP_PORT}" =~ ^[0-9]+$ && "${HTTP_PORT}" -ge 1 && "${HTTP_PORT}" -le 65535 ]] || { echo "Invalid --port: ${HTTP_PORT}" >&2; exit 2; }
[[ "${API_PORT}" =~ ^[0-9]+$ && "${API_PORT}" -ge 1 && "${API_PORT}" -le 65535 ]] || { echo "Invalid --api-port: ${API_PORT}" >&2; exit 2; }

echo "[1/5] Installing base dependencies (python3, nginx, curl, netdata)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 nginx curl ca-certificates >/dev/null
if ! command -v netdata >/dev/null 2>&1; then
  if ! apt-get install -y -qq netdata >/dev/null 2>&1; then
    echo "  -> apt has no netdata candidate; installing via official Netdata kickstart..."
    KS_TMP="$(mktemp)"
    trap 'rm -f "${KS_TMP:-}"' EXIT
    curl -fsSL https://get.netdata.cloud/kickstart.sh -o "${KS_TMP}"
    bash "${KS_TMP}" --dont-wait --disable-telemetry --stable-channel </dev/null
    rm -f "${KS_TMP}"
  fi
fi

SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
fetch_file() {
  local rel="$1" dst="$2"
  if [[ -n "${SCRIPT_DIR}" && -f "${SCRIPT_DIR}/${rel}" ]]; then
    cp "${SCRIPT_DIR}/${rel}" "${dst}"
  else
    curl -fsSL "${REPO_RAW}/${rel}" -o "${dst}"
  fi
}

echo "[2/5] Installing frontend, backend API, and Netdata plugins..."
mkdir -p "${APP_DIR}" "${DATA_DIR}" "${WEB_DIR}" /etc/netdata/go.d /usr/local/bin
fetch_file "frontend/index.html" "${WEB_DIR}/index.html"
fetch_file "backend/probe_api.py" "${APP_DIR}/probe_api.py"
fetch_file "deploy/netdata/light-probe-plugin.py" "/usr/local/bin/light-probe-plugin.py"
fetch_file "deploy/netdata/agent-ingest-plugin.py" "/usr/local/bin/agent-ingest-plugin.py"
chmod 644 "${WEB_DIR}/index.html" "${APP_DIR}/probe_api.py"
chmod 755 /usr/local/bin/light-probe-plugin.py /usr/local/bin/agent-ingest-plugin.py

PLUG_DIR="/usr/libexec/netdata/plugins.d"
[[ -d "/opt/netdata/usr/libexec/netdata/plugins.d" ]] && PLUG_DIR="/opt/netdata/usr/libexec/netdata/plugins.d"
mkdir -p "${PLUG_DIR}"
printf '#!/bin/sh\nexec /usr/bin/python3 /usr/local/bin/light-probe-plugin.py "$@"\n' > "${PLUG_DIR}/light_probe.plugin"
printf '#!/bin/sh\nexport AGENT_METRICS_FILE="/run/netdata-topo-api/agent_metrics.json"\nexec /usr/bin/python3 /usr/local/bin/agent-ingest-plugin.py "$@"\n' > "${PLUG_DIR}/agent_ingest.plugin"
ND_GRP="$(getent group netdata >/dev/null && echo netdata || echo root)"
chown "root:${ND_GRP}" "${PLUG_DIR}/light_probe.plugin" "${PLUG_DIR}/agent_ingest.plugin"
chmod 750 "${PLUG_DIR}/light_probe.plugin" "${PLUG_DIR}/agent_ingest.plugin"

echo "[3/5] Configuring minimalist Netdata parent (127.0.0.1 only)..."
ND_ETC="/etc/netdata"
[[ -d "/opt/netdata/etc/netdata" ]] && ND_ETC="/opt/netdata/etc/netdata"
mkdir -p "${ND_ETC}"
[[ -f "${ND_ETC}/netdata.conf" ]] && cp -p "${ND_ETC}/netdata.conf" "${ND_ETC}/netdata.conf.bak.$(date +%s)"
cat > "${ND_ETC}/netdata.conf" <<'EOF'
[global]
    update every = 1
[db]
    mode = dbengine
    storage tiers = 1
    dbengine page cache size = 8MiB
    dbengine multihost disk space = 128MiB
[ml]
    enabled = no
[health]
    enabled = no
[statsd]
    enabled = no
[cloud]
    enabled = no
[web]
    bind to = 127.0.0.1
    default port = 19999
    web server threads = 2
    allow connections from = localhost
    allow dashboard from = localhost
    allow netdata.conf from = localhost
[plugins]
    go.d = no
    light_probe = yes
    agent_ingest = yes
    proc = no
    diskspace = no
    cgroups = no
    tc = no
    idlejitter = no
    apps = no
    ebpf = no
    otel = no
    systemd-journal = no
    network-viewer = no
    debugfs = no
    ipmi = no
    nfacct = no
    perf = no
    slabinfo = no
    python.d = no
    charts.d = no
    node.d = no
EOF

ND_GID="$(getent group netdata | cut -d: -f3 || echo 0)"
if [[ "${ND_GID}" -gt 0 ]]; then
  read -r CUR_LO CUR_HI < /proc/sys/net/ipv4/ping_group_range 2>/dev/null || { CUR_LO=1; CUR_HI=0; }
  if (( CUR_LO > CUR_HI )); then
    PG_LO="${ND_GID}"; PG_HI="${ND_GID}"
  else
    PG_LO=$(( CUR_LO < ND_GID ? CUR_LO : ND_GID ))
    PG_HI=$(( CUR_HI > ND_GID ? CUR_HI : ND_GID ))
  fi
  echo "net.ipv4.ping_group_range = ${PG_LO} ${PG_HI}" > /etc/sysctl.d/99-netdata-topo-parent.conf
  sysctl -q -w "net.ipv4.ping_group_range=${PG_LO} ${PG_HI}" 2>/dev/null || true
fi
systemctl enable --now netdata
systemctl restart netdata

echo "[4/5] Configuring netdata-topo-api service & empty-canvas data dir..."
chmod 755 "${APP_DIR}" "${DATA_DIR}"
TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
(
  umask 077
  [[ -f "${DATA_DIR}/agents.json" ]] || printf '[{"id":"parent","name":"主控本机","type":"local","netdata_dir":"/etc/netdata/go.d"}]\n' > "${DATA_DIR}/agents.json"
  [[ -f "${DATA_DIR}/probes.json" ]] || printf '[]\n' > "${DATA_DIR}/probes.json"
  [[ -f "${DATA_DIR}/topology.json" ]] || printf '{"version":2,"nodes":[],"edges":[],"settings":{"autoDiscover":false}}\n' > "${DATA_DIR}/topology.json"
  if [[ ! -f "${APP_DIR}/env" ]]; then
    cat > "${APP_DIR}/env" <<EOF
ADMIN_TOKEN="${TOKEN}"
TOPO_DATA_DIR="${DATA_DIR}"
AGENT_METRICS_FILE="/run/netdata-topo-api/agent_metrics.json"
LISTEN_HOST="127.0.0.1"
LISTEN_PORT="${API_PORT}"
NETDATA_URL="http://127.0.0.1:19999"
EOF
  elif grep -q '^AGENT_METRICS_FILE=' "${APP_DIR}/env"; then
    sed -i 's|^AGENT_METRICS_FILE=.*|AGENT_METRICS_FILE="/run/netdata-topo-api/agent_metrics.json"|' "${APP_DIR}/env"
  else
    echo 'AGENT_METRICS_FILE="/run/netdata-topo-api/agent_metrics.json"' >> "${APP_DIR}/env"
  fi
)
chmod 600 "${APP_DIR}/env" "${DATA_DIR}/agents.json" "${DATA_DIR}/probes.json" "${DATA_DIR}/topology.json"

cat > /etc/systemd/system/netdata-topo-api.service <<EOF
[Unit]
Description=Netdata Topo Ping Probe Manager & Scrubbing API
After=network-online.target netdata.service
Wants=network-online.target

[Service]
Type=simple
Environment=MALLOC_ARENA_MAX=1
EnvironmentFile=${APP_DIR}/env
ExecStart=/usr/bin/python3 ${APP_DIR}/probe_api.py
Restart=always
RestartSec=3
RuntimeDirectory=netdata-topo-api
RuntimeDirectoryMode=0755
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=${DATA_DIR} /etc/netdata/go.d

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now netdata-topo-api
systemctl restart netdata-topo-api

echo "[5/5] Configuring hardened Nginx site..."
cat > /etc/nginx/conf.d/netdata-topo-zones.conf <<'EOF'
proxy_cache_path /var/cache/nginx/netdata_api levels=1:2 keys_zone=netdata_api:4m max_size=32m inactive=5m use_temp_path=off;
limit_req_zone $binary_remote_addr zone=api_data_rl:4m rate=12r/s;
limit_req_zone $binary_remote_addr zone=api_probes_rl:4m rate=10r/m;
EOF
mkdir -p /var/cache/nginx/netdata_api /etc/nginx/sites-available /etc/nginx/sites-enabled /etc/nginx/conf.d

LISTEN_V6=""
[[ -f /proc/net/if_inet6 ]] && LISTEN_V6="    listen [::]:${HTTP_PORT};"
cat > /etc/nginx/sites-available/netdata-topo-ping.conf <<EOF
server {
    listen ${HTTP_PORT};
${LISTEN_V6}
    server_name ${DOMAIN};
    root ${WEB_DIR};
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header Referrer-Policy "no-referrer" always;

    location ~* (\.bak|\.old|\.orig|\.tmp|\.swp|/\.[^/]+) { return 404; }
    location = / {
        try_files /index.html =404;
        add_header Cache-Control "no-cache" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header X-Frame-Options "SAMEORIGIN" always;
        add_header Referrer-Policy "no-referrer" always;
        add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'self'" always;
    }
    location = /api/probes/meta {
        limit_except GET HEAD { deny all; }
        limit_req zone=api_data_rl burst=20 nodelay;
        proxy_pass http://127.0.0.1:${API_PORT}; proxy_set_header Host \$host; proxy_set_header X-Real-IP \$remote_addr;
        proxy_cache netdata_api; proxy_cache_key "probes_meta"; proxy_cache_valid 200 2s; proxy_ignore_headers Cache-Control Expires Set-Cookie;
        add_header X-Content-Type-Options "nosniff" always;
    }
    location ^~ /api/probes {
        limit_req zone=api_probes_rl burst=10 nodelay;
        proxy_pass http://127.0.0.1:${API_PORT}; proxy_set_header Host \$host; proxy_set_header X-Real-IP \$remote_addr;
        proxy_read_timeout 70s; client_max_body_size 64k;
        add_header Cache-Control "no-store" always;
        add_header X-Content-Type-Options "nosniff" always;
    }
    location ^~ /api/agent/ {
        limit_req zone=api_data_rl burst=40 nodelay; access_log off;
        proxy_pass http://127.0.0.1:${API_PORT}; proxy_set_header Host \$host; proxy_set_header X-Real-IP \$remote_addr;
        proxy_http_version 1.1; client_max_body_size 32k;
        add_header Cache-Control "no-store" always;
        add_header X-Content-Type-Options "nosniff" always;
    }
    location = /api/v3/data {
        limit_except GET HEAD { deny all; }
        limit_req zone=api_data_rl burst=25 nodelay; access_log off;
        if (\$args ~* "(^|&)[^=&]*%[^=&]*=") { return 403; }
        if (\$args ~* "(^|&)(contexts|after|points|group_by|time_group|tier|options|format)=[^&]*&(.*&)?\2=") { return 403; }
        if (\$args ~* "(^|&)(nodes|scope_nodes|scope_contexts|instances|dimensions|before)=") { return 403; }
        if (\$arg_format !~ "^(|json2)\$") { return 403; }
        if (\$arg_contexts !~ "^(portcheck\.status|portcheck\.latency|ping\.host_packets|ping\.host_rtt|tunnel\.traffic)((%7[cC]|[|])(portcheck\.status|portcheck\.latency|ping\.host_packets|ping\.host_rtt|tunnel\.traffic)){0,4}\$") { return 403; }
        if (\$arg_after !~ "^-(30|60|300|1800|3600|21600|86400)\$") { return 403; }
        if (\$arg_points !~ "^(3|30|60|90|120|144|288|300|360|720|4320)\$") { return 403; }
        proxy_pass http://127.0.0.1:${API_PORT}; proxy_set_header Host \$host; proxy_set_header X-Real-IP \$remote_addr; proxy_http_version 1.1;
        proxy_cache netdata_api; proxy_cache_key "v3d|\$arg_contexts|\$arg_after|\$arg_points|\$arg_group_by|\$arg_time_group|\$arg_tier|\$arg_options|\$arg_format";
        proxy_cache_bypass \$http_authorization; proxy_no_cache \$http_authorization;
        proxy_cache_valid 200 1s; proxy_cache_lock on; proxy_ignore_headers Cache-Control Expires Set-Cookie;
        add_header X-Content-Type-Options "nosniff" always;
    }
    location / { return 404; }
}
EOF
ln -sf /etc/nginx/sites-available/netdata-topo-ping.conf /etc/nginx/sites-enabled/netdata-topo-ping.conf
[[ "${DOMAIN}" == "_" ]] && rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl enable --now nginx && systemctl reload nginx

SCHEME="http"
if [[ "${ENABLE_SSL}" == "1" && "${DOMAIN}" != "_" ]]; then
  echo "[SSL] Installing certbot and requesting HTTPS certificate for ${DOMAIN}..."
  if apt-get install -y -qq certbot python3-certbot-nginx >/dev/null 2>&1 \
     && certbot --nginx -d "${DOMAIN}" --non-interactive --agree-tos --register-unsafely-without-email --redirect </dev/null; then
    SCHEME="https"
  else
    echo "[WARN] Automatic SSL failed; site is still reachable via HTTP. Check DNS A record and run: certbot --nginx -d ${DOMAIN}" >&2
  fi
fi

DISP_HOST="${DOMAIN}"
if [[ "${DISP_HOST}" == "_" ]]; then
  DISP_HOST="$(curl -4 -fsS --max-time 4 https://api.ipify.org 2>/dev/null || hostname -I 2>/dev/null | awk '{print $1}' || echo '<YOUR_SERVER_IP>')"
fi
PORT_SUFFIX=""
[[ ("${SCHEME}" == "http" && "${HTTP_PORT}" != "80") || ("${SCHEME}" == "https" && "${HTTP_PORT}" != "443") ]] && PORT_SUFFIX=":${HTTP_PORT}"

HTTP_WARN=""
[[ "${SCHEME}" == "http" ]] && HTTP_WARN=$'\n[WARN] Running over plaintext HTTP. Before adding public child agents, enable HTTPS (Cloudflare proxy or certbot) so tokens and probe targets are encrypted.'

cat <<EOF

======================================================
[OK] netdata-topo-ping Parent installed successfully!
Web URL     : ${SCHEME}://${DISP_HOST}${PORT_SUFFIX}/
Admin Token : run 'grep ADMIN_TOKEN ${APP_DIR}/env' on this server
Next step   : Open the Web UI -> Unlock Admin -> Click "+ 接入新机器" to add child nodes!${HTTP_WARN}
======================================================
EOF
