#!/usr/bin/env bash
# Generate /etc/nginx/conf.d/cloudflare-realip.conf from official Cloudflare IP lists.
# Ensures CF-Connecting-IP is ONLY trusted when TCP peer is a real Cloudflare edge IP
# and provides $is_cf_or_local (via $realip_remote_addr) to block direct-to-origin bypasses.
set -euo pipefail

OUT="${1:-/etc/nginx/conf.d/cloudflare-realip.conf}"
V4="$(curl -fsS --max-time 10 https://www.cloudflare.com/ips-v4)"
V6="$(curl -fsS --max-time 10 https://www.cloudflare.com/ips-v6)"

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

{
  echo "# Auto-generated Cloudflare official IP ranges (real_ip + origin guard)"
  while IFS= read -r cidr; do [[ -n "$cidr" ]] && echo "set_real_ip_from ${cidr};"; done <<< "$V4"
  while IFS= read -r cidr; do [[ -n "$cidr" ]] && echo "set_real_ip_from ${cidr};"; done <<< "$V6"
  echo "real_ip_header CF-Connecting-IP;"
  echo "real_ip_recursive on;"
  echo ""
  echo 'geo $realip_remote_addr $is_cf_or_local {'
  echo "    default 0;"
  echo "    127.0.0.1/32 1;"
  echo "    ::1/128 1;"
  while IFS= read -r cidr; do [[ -n "$cidr" ]] && echo "    ${cidr} 1;"; done <<< "$V4"
  while IFS= read -r cidr; do [[ -n "$cidr" ]] && echo "    ${cidr} 1;"; done <<< "$V6"
  echo "}"
} > "$TMP"

install -m 644 "$TMP" "$OUT"
echo "Wrote $OUT (run 'nginx -t && systemctl restart nginx' to apply)."
