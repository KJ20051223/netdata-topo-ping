#!/usr/bin/env bash
# Generate /etc/nginx/conf.d/cloudflare-realip.conf from official Cloudflare IP lists.
# Ensures CF-Connecting-IP is ONLY trusted when TCP peer is a real Cloudflare edge IP
# and provides $is_cf_or_local (via $realip_remote_addr) to block direct-to-origin bypasses.
set -euo pipefail

OUT="${1:-/etc/nginx/conf.d/cloudflare-realip.conf}"
V4="$(curl -fsS --max-time 10 https://www.cloudflare.com/ips-v4)"
V6="$(curl -fsS --max-time 10 https://www.cloudflare.com/ips-v6)"

V4_RE='^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$'
V6_RE='^[0-9a-fA-F:]+/([0-9]|[1-9][0-9]|1[01][0-9]|12[0-8])$'
v4_cnt=0; v6_cnt=0
while IFS= read -r c; do
  [[ -z "$c" ]] && continue
  [[ "$c" =~ $V4_RE ]] || { echo "Invalid IPv4 CIDR from upstream: $c" >&2; exit 1; }
  v4_cnt=$((v4_cnt + 1))
done <<< "$V4"
while IFS= read -r c; do
  [[ -z "$c" ]] && continue
  [[ "$c" =~ $V6_RE ]] || { echo "Invalid IPv6 CIDR from upstream: $c" >&2; exit 1; }
  v6_cnt=$((v6_cnt + 1))
done <<< "$V6"
(( v4_cnt >= 5 && v6_cnt >= 3 )) || { echo "Unexpected CIDR count (v4=$v4_cnt, v6=$v6_cnt)" >&2; exit 1; }

TMP="$(mktemp)"
BAK="${OUT}.bak"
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

[[ -f "$OUT" ]] && cp -p "$OUT" "$BAK"
install -m 644 "$TMP" "$OUT"
if command -v nginx >/dev/null 2>&1; then
  if ! nginx -t >/dev/null 2>&1; then
    echo "nginx -t failed, rolling back $OUT" >&2
    [[ -f "$BAK" ]] && mv -f "$BAK" "$OUT" || rm -f "$OUT"
    exit 1
  fi
fi
echo "Wrote $OUT (v4=${v4_cnt}, v6=${v6_cnt}; run 'systemctl restart nginx' to apply)."
