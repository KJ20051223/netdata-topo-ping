#!/bin/sh
# Ultra-lightweight OpenWrt HTTPS Pull/Push Probe & WAN Traffic Agent
# Zero extra packages required (uses built-in ash, awk, ping, nc, curl, jsonfilter).
# Config: /etc/netdata-topo-agent.conf (chmod 600)

CONF="${1:-/etc/netdata-topo-agent.conf}"
[ -r "$CONF" ] || { echo "[topo-agent] missing config: $CONF" >&2; exit 2; }
# shellcheck disable=SC1090
. "$CONF"

[ -n "$PARENT_URL" ] && [ -n "$AGENT_ID" ] && [ -n "$AGENT_TOKEN" ] || {
  echo "[topo-agent] PARENT_URL, AGENT_ID, AGENT_TOKEN required" >&2; exit 2;
}
PARENT_URL="${PARENT_URL%/}"
PUSH_SEC="${PUSH_SEC:-5}"
POLL_TICKS="${POLL_TICKS:-12}"
TMP_DIR="/tmp/netdata-topo-agent"
mkdir -p "$TMP_DIR"
ROOT_CA="$TMP_DIR/root-ca.pem"
CA_BUNDLE="/etc/ssl/certs/ca-certificates.crt"

extract_root_ca() {
  case "$PARENT_URL" in https://*) ;; *) return 0 ;; esac
  [ -r "$CA_BUNDLE" ] || return 0
  local n lo hi mid
  n=$(grep -c '^-----BEGIN CERTIFICATE-----' "$CA_BUNDLE" 2>/dev/null || echo 0)
  [ "$n" -gt 1 ] 2>/dev/null || return 0
  lo=1; hi="$n"
  while [ "$lo" -lt "$hi" ]; do
    mid=$(( (lo + hi) / 2 ))
    awk -v s="$lo" -v e="$mid" '/^-----BEGIN CERTIFICATE-----/{i++} i>=s && i<=e{print}' "$CA_BUNDLE" > "$ROOT_CA.try"
    if curl -sS --http1.1 --cacert "$ROOT_CA.try" --connect-timeout 3 --max-time 5 -o /dev/null "${PARENT_URL}/api/probes/meta" 2>/dev/null; then
      hi="$mid"
    else
      lo=$((mid + 1))
    fi
  done
  awk -v s="$lo" -v e="$lo" '/^-----BEGIN CERTIFICATE-----/{i++} i>=s && i<=e{print}' "$CA_BUNDLE" > "$ROOT_CA.new"
  rm -f "$ROOT_CA.try"
  if [ -s "$ROOT_CA.new" ] && curl -sS --http1.1 --cacert "$ROOT_CA.new" --connect-timeout 3 --max-time 5 -o /dev/null "${PARENT_URL}/api/probes/meta" 2>/dev/null; then
    mv -f "$ROOT_CA.new" "$ROOT_CA"
  else
    rm -f "$ROOT_CA.new" "$ROOT_CA"
  fi
}

curl_req() {
  local rc
  if [ -s "$ROOT_CA" ]; then
    curl --cacert "$ROOT_CA" "$@"
    rc=$?
    if [ "$rc" -eq 60 ] || [ "$rc" -eq 77 ]; then
      rm -f "$ROOT_CA"
      extract_root_ca
      [ -s "$ROOT_CA" ] && curl --cacert "$ROOT_CA" "$@" || curl "$@"
      return $?
    fi
    return $rc
  fi
  curl "$@"
}

detect_iface() {
  if [ -n "$TRAFFIC_IFACE" ] && [ "$TRAFFIC_IFACE" != "auto" ]; then
    echo "$TRAFFIC_IFACE"; return
  fi
  ip -o route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}'
}

read_iface() {
  awk -v d="${1}:" '$1==d {print $2, $10}' /proc/net/dev 2>/dev/null
}

read_uptime() {
  local up _
  read -r up _ < /proc/uptime 2>/dev/null || up=0
  printf '%s' "$up"
}

sync_nft_acct() {
  command -v nft >/dev/null 2>&1 || return 0
  [ "${LINK_ACCT:-1}" = "0" ] && return 0
  local nf="$TMP_DIR/sr_acct.nft"
  {
    echo "table inet sr_acct {"
    while IFS="$(printf '\t')" read -r k _m h _p; do
      [ -z "$k" ] && continue
      printf '%s\n' "$h" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' || continue
      local ck
      ck=$(printf '%s' "$k" | tr -c 'A-Za-z0-9_' '_')
      echo "  counter c_${ck}_in {}"
      echo "  counter c_${ck}_out {}"
    done < "$TMP_DIR/jobs.tsv"
    echo "  chain acct_out { type filter hook output priority filter - 10; policy accept;"
    while IFS="$(printf '\t')" read -r k _m h _p; do
      [ -z "$k" ] && continue
      printf '%s\n' "$h" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' || continue
      ck=$(printf '%s' "$k" | tr -c 'A-Za-z0-9_' '_')
      echo "    ip daddr ${h} counter name \"c_${ck}_in\""
    done < "$TMP_DIR/jobs.tsv"
    echo "  }"
    echo "  chain acct_in { type filter hook input priority filter - 10; policy accept;"
    while IFS="$(printf '\t')" read -r k _m h _p; do
      [ -z "$k" ] && continue
      printf '%s\n' "$h" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' || continue
      ck=$(printf '%s' "$k" | tr -c 'A-Za-z0-9_' '_')
      echo "    ip saddr ${h} counter name \"c_${ck}_out\""
    done < "$TMP_DIR/jobs.tsv"
    echo "  }"
    echo "  chain acct_fwd { type filter hook forward priority filter - 10; policy accept;"
    while IFS="$(printf '\t')" read -r k _m h _p; do
      [ -z "$k" ] && continue
      printf '%s\n' "$h" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' || continue
      ck=$(printf '%s' "$k" | tr -c 'A-Za-z0-9_' '_')
      echo "    ip daddr ${h} counter name \"c_${ck}_in\""
      echo "    ip saddr ${h} counter name \"c_${ck}_out\""
    done < "$TMP_DIR/jobs.tsv"
    echo "  }"
    echo "}"
  } > "$nf"
  if ! cmp -s "$nf" "$TMP_DIR/sr_acct.applied" 2>/dev/null || ! nft list table inet sr_acct >/dev/null 2>&1; then
    nft delete table inet sr_acct 2>/dev/null || true
    if nft -f "$nf" 2>/dev/null; then
      cp "$nf" "$TMP_DIR/sr_acct.applied"
      rm -f "$TMP_DIR/prev_acct.tsv"
    fi
  fi
}

read_nft_links() {
  command -v nft >/dev/null 2>&1 || return 0
  [ "${LINK_ACCT:-1}" = "0" ] && return 0
  nft list counters table inet sr_acct 2>/dev/null | awk '
    /counter c_/ { name=$2 }
    /bytes / { for(i=1;i<=NF;i++) if($i=="bytes"){ print name, $(i+1); break } }
  ' > "$TMP_DIR/cur_acct.tsv"
}

probe_one() {
  local key="$1" mode="$2" host="$3" port="$4" outf="$5"
  local st="" lat="" sent="" rcv="" rtt=""
  if [ "$mode" = "tcp" ] || [ "$mode" = "tcp_only" ]; then
    local t0 t1
    t0=$(read_uptime)
    if nc -z -w 2 "$host" "$port" >/dev/null 2>&1; then
      t1=$(read_uptime)
      st="success"
      lat=$(awk -v a="$t0" -v b="$t1" 'BEGIN{d=(b-a)*1000; if(d<0.5) d=0.5; printf "%.1f", d}')
    else
      st="timeout"
    fi
  fi
  if [ "$mode" = "tcp" ] || [ "$mode" = "icmp" ]; then
    local pout
    pout=$(ping -c 1 -W 2 "$host" 2>/dev/null)
    sent=1
    case "$pout" in
      *time=*)
        rtt="${pout#*time=}"
        rtt="${rtt%% *}"
        rcv=1
        ;;
      *)
        rtt=""
        rcv=0
        ;;
    esac
  fi
  local j="{\"key\":\"${key}\""
  [ -n "$st" ] && j="${j},\"status\":\"${st}\""
  [ -n "$lat" ] && j="${j},\"latencyMs\":${lat}"
  [ -n "$sent" ] && j="${j},\"sent\":${sent},\"received\":${rcv}"
  [ -n "$rtt" ] && j="${j},\"minMs\":${rtt},\"maxMs\":${rtt},\"avgMs\":${rtt}"
  printf '%s}\n' "$j" > "$outf"
}

poll_desired() {
  local hdr="$TMP_DIR/hdr" body="$TMP_DIR/desired.json" code
  if [ -n "$ETAG" ]; then
    code=$(curl_req -sS --http1.1 --max-time 6 -D "$hdr" -o "$body.new" -w '%{http_code}' \
      -H "Authorization: Bearer ${AGENT_TOKEN}" -H "X-Agent-Id: ${AGENT_ID}" \
      -H "If-None-Match: ${ETAG}" "${PARENT_URL}/api/agent/desired" 2>/dev/null)
  else
    code=$(curl_req -sS --http1.1 --max-time 6 -D "$hdr" -o "$body.new" -w '%{http_code}' \
      -H "Authorization: Bearer ${AGENT_TOKEN}" -H "X-Agent-Id: ${AGENT_ID}" \
      "${PARENT_URL}/api/agent/desired" 2>/dev/null)
  fi
  if [ "$code" = "200" ]; then
    mv -f "$body.new" "$body"
    ETAG=$(awk -F': ' 'tolower($1)=="etag"{gsub(/\r/,"",$2); print $2; exit}' "$hdr")
    jsonfilter -i "$body" -e '@.probes[*]' 2>/dev/null | while IFS= read -r item; do
      k=$(printf '%s' "$item" | jsonfilter -e '@.key' 2>/dev/null)
      m=$(printf '%s' "$item" | jsonfilter -e '@.mode' 2>/dev/null)
      h=$(printf '%s' "$item" | jsonfilter -e '@.host' 2>/dev/null)
      p=$(printf '%s' "$item" | jsonfilter -e '@.port' 2>/dev/null)
      [ -n "$k" ] && [ -n "$h" ] && printf '%s\t%s\t%s\t%s\n' "$k" "${m:-icmp}" "$h" "${p:-0}"
    done > "$TMP_DIR/jobs.tsv"
    sync_nft_acct
  else
    rm -f "$body.new"
  fi
}

ETAG=""
TICK=0
IFACE=$(detect_iface)
PREV_UP=$(read_uptime)
PREV_BYTES=$([ -n "$IFACE" ] && read_iface "$IFACE")
: > "$TMP_DIR/jobs.tsv"
[ -s "$ROOT_CA" ] || extract_root_ca

while true; do
  if [ $((TICK % POLL_TICKS)) -eq 0 ]; then
    poll_desired
    IFACE=$(detect_iface)
    if [ -s "$TMP_DIR/jobs.tsv" ] && ! nft list table inet sr_acct >/dev/null 2>&1; then
      sync_nft_acct
    fi
  fi
  TICK=$((TICK + 1))

  rm -f "$TMP_DIR"/res_*.json
  idx=0
  while IFS="$(printf '\t')" read -r k m h p; do
    [ -z "$k" ] && continue
    case "$h" in -*) continue ;; esac
    idx=$((idx + 1))
    probe_one "$k" "$m" "$h" "$p" "$TMP_DIR/res_${idx}.json" &
  done < "$TMP_DIR/jobs.tsv"
  wait

  RES_JSON=""
  for f in "$TMP_DIR"/res_*.json; do
    [ -f "$f" ] || continue
    IFS= read -r line < "$f" || continue
    [ -n "$RES_JSON" ] && RES_JSON="${RES_JSON},${line}" || RES_JSON="$line"
  done

  TR_JSON=""
  LINKS_JSON=""
  NOW_UP=$(read_uptime)
  CUR_BYTES=""
  [ -n "$IFACE" ] && CUR_BYTES=$(read_iface "$IFACE")
  if [ -n "$TRAFFIC_IFACE" ] && [ "${LINK_ACCT:-1}" != "0" ]; then
    read_nft_links
  else
    : > "$TMP_DIR/cur_acct.tsv"
  fi

  [ -f "$TMP_DIR/prev_acct.tsv" ] || : > "$TMP_DIR/prev_acct.tsv"
  EXTRA_JSON=$(awk -v p="$PREV_BYTES" -v c="$CUR_BYTES" -v t0="$PREV_UP" -v t1="$NOW_UP" '
    BEGIN { dt = t1 - t0 }
    FILENAME ~ /prev_acct/ { prev[$1]=$2; next }
    FILENAME ~ /cur_acct/ { cur[$1]=$2; next }
    {
      k=$1; ck=k; gsub(/[^A-Za-z0-9_]/, "_", ck);
      cin="c_" ck "_in"; cout="c_" ck "_out";
      if ((cin in cur) && (cin in prev) && dt > 0.1) {
        din = cur[cin] - prev[cin]; if (din < 0) din = 0;
        dout = cur[cout] - prev[cout]; if (dout < 0) dout = 0;
        if (n++) links = links ",";
        links = links sprintf("\"%s\":{\"inKbps\":%.2f,\"outKbps\":%.2f}", k, din*8/1000/dt, dout*8/1000/dt);
      }
    }
    END {
      if (p != "" && c != "" && dt > 0.1) {
        split(p,a," "); split(c,b," ");
        drx = b[1] - a[1]; if (drx < 0) drx = 0;
        dtx = b[2] - a[2]; if (dtx < 0) dtx = 0;
        printf ",\"traffic\":{\"inKbps\":%.2f,\"outKbps\":%.2f}", drx*8/1000/dt, dtx*8/1000/dt;
      }
      if (links != "") printf ",\"trafficLinks\":{%s}", links;
    }
  ' "$TMP_DIR/prev_acct.tsv" "$TMP_DIR/cur_acct.tsv" "$TMP_DIR/jobs.tsv" 2>/dev/null)
  [ -n "$CUR_BYTES" ] && PREV_BYTES="$CUR_BYTES"
  PREV_UP="$NOW_UP"
  [ -s "$TMP_DIR/cur_acct.tsv" ] && mv -f "$TMP_DIR/cur_acct.tsv" "$TMP_DIR/prev_acct.tsv"

  if [ -n "$RES_JSON" ] || [ -n "$EXTRA_JSON" ]; then
    PAYLOAD="{\"ts\":$(date +%s),\"results\":[${RES_JSON}]${EXTRA_JSON}}"
    curl_req -sS --http1.1 --connect-timeout 3 --max-time 5 -o /dev/null -X POST \
      -H "Authorization: Bearer ${AGENT_TOKEN}" -H "X-Agent-Id: ${AGENT_ID}" \
      -H "Content-Type: application/json" -d "$PAYLOAD" \
      "${PARENT_URL}/api/agent/ingest" >/dev/null 2>&1 || true
  fi
  sleep "$PUSH_SEC"
done
