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
    rtt=$(printf '%s\n' "$pout" | awk -F'time=' '/time=/{split($2,a," "); print a[1]; exit}')
    if [ -n "$rtt" ]; then rcv=1; else rcv=0; fi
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
    code=$(curl -sS --max-time 6 -D "$hdr" -o "$body.new" -w '%{http_code}' \
      -H "Authorization: Bearer ${AGENT_TOKEN}" -H "X-Agent-Id: ${AGENT_ID}" \
      -H "If-None-Match: ${ETAG}" "${PARENT_URL}/api/agent/desired" 2>/dev/null)
  else
    code=$(curl -sS --max-time 6 -D "$hdr" -o "$body.new" -w '%{http_code}' \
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

while true; do
  if [ $((TICK % POLL_TICKS)) -eq 0 ]; then
    poll_desired
    IFACE=$(detect_iface)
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
    line=$(cat "$f")
    [ -n "$RES_JSON" ] && RES_JSON="${RES_JSON},${line}" || RES_JSON="$line"
  done

  TR_JSON=""
  NOW_UP=$(read_uptime)
  if [ -n "$IFACE" ]; then
    CUR_BYTES=$(read_iface "$IFACE")
    if [ -n "$CUR_BYTES" ] && [ -n "$PREV_BYTES" ]; then
      TR_JSON=$(awk -v p="$PREV_BYTES" -v c="$CUR_BYTES" -v t0="$PREV_UP" -v t1="$NOW_UP" 'BEGIN{
        split(p,a," "); split(c,b," "); dt=t1-t0;
        if(dt>0.1){
          drx=b[1]-a[1]; if(drx<0) drx=0;
          dtx=b[2]-a[2]; if(dtx<0) dtx=0;
          printf ",\"traffic\":{\"inKbps\":%.2f,\"outKbps\":%.2f}", drx*8/1000/dt, dtx*8/1000/dt;
        }
      }')
    fi
    PREV_BYTES="$CUR_BYTES"
  fi
  PREV_UP="$NOW_UP"

  if [ -n "$RES_JSON" ] || [ -n "$TR_JSON" ]; then
    PAYLOAD="{\"ts\":$(date +%s),\"results\":[${RES_JSON}]${TR_JSON}}"
    curl -sS --http1.1 --connect-timeout 3 --max-time 5 -o /dev/null -X POST \
      -H "Authorization: Bearer ${AGENT_TOKEN}" -H "X-Agent-Id: ${AGENT_ID}" \
      -H "Content-Type: application/json" -d "$PAYLOAD" \
      "${PARENT_URL}/api/agent/ingest" >/dev/null 2>&1 || true
  fi
  sleep "$PUSH_SEC"
done
