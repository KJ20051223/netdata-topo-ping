#!/usr/bin/env python3
"""Zero-dependency Netdata external plugin bridging HTTPS Pull-Agent results
from probe_api.py (agent_metrics.json) into Netdata dbengine charts."""
import json, os, re, signal, sys, time

UPDATE_EVERY = max(1, int(sys.argv[1])) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 1
_ENV_METRICS_FILE = os.environ.get("AGENT_METRICS_FILE", "").strip()
_CANDIDATE_METRICS = (
    (_ENV_METRICS_FILE,) if _ENV_METRICS_FILE
    else ("/run/netdata-topo-api/agent_metrics.json", "/opt/netdata-topo-api/data/agent_metrics.json")
)
METRICS_FILE = _CANDIDATE_METRICS[0]
OBSOLETE_SEC = 60.0
SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{2,40}$")

running = True
def _stop(_sig, _frame):
    global running
    running = False

signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)

def write_lines(lines):
    global running
    if not lines:
        return True
    try:
        sys.stdout.write("\n".join(lines) + "\n")
        sys.stdout.flush()
        return True
    except (BrokenPipeError, OSError):
        running = False
        return False

def emit_tick(probes: dict, emitted: dict, now: float, last_ts: dict = None, traffic: dict = None, traffic_links: dict = None):
    if last_ts is None:
        last_ts = {}
    if traffic is None:
        traffic = {}
    if traffic_links is None:
        traffic_links = {}
    out, active = [], set()
    for key, rec in probes.items():
        if not isinstance(rec, dict) or not SAFE_KEY_RE.match(str(key)):
            continue
        ts = float(rec.get("ts") or 0)
        if now - ts > OBSOLETE_SEC:
            continue
        mode = rec.get("mode", "tcp_only")
        ue = max(1, min(60, int(rec.get("interval") or UPDATE_EVERY)))
        tcp_ts = float(rec.get("tcpTs") or ts)
        icmp_ts = float(rec.get("icmpTs") or ts)
        if mode in ("tcp", "tcp_only"):
            c_st, c_lt = f"portcheck_{key}.port_0_status", f"portcheck_{key}.port_0_connection_latency"
            active.update((c_st, c_lt))
            d1 = f"CHART {c_st} '' 'TCP Check Status' 'boolean' 'status' 'portcheck.status' line 70020 {ue}"
            d2 = f"CHART {c_lt} '' 'TCP Connection Latency' 'ms' 'latency' 'portcheck.latency' line 70021 {ue}"
            if emitted.get(c_st) != d1:
                emitted[c_st], emitted[c_lt] = d1, d2
                out += [d1, "DIMENSION success success absolute 1 1", "DIMENSION failed failed absolute 1 1", "DIMENSION timeout timeout absolute 1 1", d2, "DIMENSION time time absolute 1 1000"]
            if tcp_ts > float(last_ts.get((key, "tcp")) or 0.0) and rec.get("status") in ("success", "failed", "timeout"):
                st = rec["status"]
                out += [f"BEGIN {c_st}", f"SET success = {1 if st == 'success' else 0}", f"SET failed = {1 if st == 'failed' else 0}", f"SET timeout = {1 if st == 'timeout' else 0}", "END"]
                lat = rec.get("latencyMs")
                if isinstance(lat, (int, float)):
                    out += [f"BEGIN {c_lt}", f"SET time = {int(round(lat * 1000))}", "END"]
                last_ts[(key, "tcp")] = tcp_ts
        if mode in ("tcp", "icmp"):
            c_pk, c_rt = f"ping_{key}.host_packets_target", f"ping_{key}.host_rtt_target"
            active.update((c_pk, c_rt))
            d1 = f"CHART {c_pk} '' 'Ping Packets' 'packets' 'packets' 'ping.host_packets' line 70030 {ue}"
            d2 = f"CHART {c_rt} '' 'Ping RTT' 'milliseconds' 'rtt' 'ping.host_rtt' area 70031 {ue}"
            if emitted.get(c_pk) != d1:
                emitted[c_pk], emitted[c_rt] = d1, d2
                out += [d1, "DIMENSION received received absolute 1 1", "DIMENSION sent sent absolute 1 1", d2, "DIMENSION min min absolute 1 1000", "DIMENSION max max absolute 1 1000", "DIMENSION avg avg absolute 1 1000"]
            if icmp_ts > float(last_ts.get((key, "icmp")) or 0.0) and "sent" in rec:
                out += [f"BEGIN {c_pk}", f"SET received = {int(rec.get('received') or 0)}", f"SET sent = {int(rec.get('sent') or 0)}", "END"]
                if isinstance(rec.get("avgMs"), (int, float)):
                    out += [f"BEGIN {c_rt}", f"SET min = {int(round(float(rec.get('minMs') or 0) * 1000))}", f"SET max = {int(round(float(rec.get('maxMs') or 0) * 1000))}", f"SET avg = {int(round(float(rec['avgMs']) * 1000))}", "END"]
                last_ts[(key, "icmp")] = icmp_ts
    for aid, trec in traffic.items():
        if not isinstance(trec, dict) or not SAFE_KEY_RE.match(str(aid)):
            continue
        ts = float(trec.get("ts") or 0)
        if now - ts > OBSOLETE_SEC:
            continue
        cid = f"tunnel.agent_{aid}"
        active.add(cid)
        d_tr = f"CHART {cid} '' '{aid} traffic' 'kilobits/s' tunnel tunnel.traffic line 90050 {UPDATE_EVERY}"
        if emitted.get(cid) != d_tr:
            emitted[cid] = d_tr
            out += [d_tr, "DIMENSION in '' absolute 1 1000", "DIMENSION out '' absolute 1 1000"]
        if ts > float(last_ts.get((aid, "traffic")) or 0.0):
            in_m = int(round(max(0.0, float(trec.get("inKbps") or 0.0)) * 1000))
            out_m = int(round(max(0.0, float(trec.get("outKbps") or 0.0)) * 1000))
            out += [f"BEGIN {cid}", f"SET in = {in_m}", f"SET out = {out_m}", "END"]
            last_ts[(aid, "traffic")] = ts
    for lk, lrec in traffic_links.items():
        if not isinstance(lrec, dict) or not SAFE_KEY_RE.match(str(lk)):
            continue
        ts = float(lrec.get("ts") or 0)
        if now - ts > OBSOLETE_SEC:
            continue
        cid = f"tunnel.link_{lk}"
        active.add(cid)
        d_tr = f"CHART {cid} '' '{lk} link traffic' 'kilobits/s' tunnel tunnel.traffic line 90060 {UPDATE_EVERY}"
        if emitted.get(cid) != d_tr:
            emitted[cid] = d_tr
            out += [d_tr, "DIMENSION in '' absolute 1 1000", "DIMENSION out '' absolute 1 1000"]
        if ts > float(last_ts.get((lk, "link_traffic")) or 0.0):
            in_m = int(round(max(0.0, float(lrec.get("inKbps") or 0.0)) * 1000))
            out_m = int(round(max(0.0, float(lrec.get("outKbps") or 0.0)) * 1000))
            out += [f"BEGIN {cid}", f"SET in = {in_m}", f"SET out = {out_m}", "END"]
            last_ts[(lk, "link_traffic")] = ts
    for old_cid in list(emitted.keys()):
        if old_cid not in active:
            out.append(emitted.pop(old_cid) + " 'obsolete'")
    for old_k in list(last_ts.keys()):
        base_k = old_k[0] if isinstance(old_k, tuple) else old_k
        if base_k not in probes and base_k not in traffic and base_k not in traffic_links:
            last_ts.pop(old_k, None)
    return write_lines(out)

def _pick_metrics_file():
    for p in _CANDIDATE_METRICS:
        if os.path.isfile(p):
            return p
    return _CANDIDATE_METRICS[0]

def main():
    emitted, cache, tcache, lcache, last_ts, last_stat, perm_warned = {}, {}, {}, {}, {}, None, False
    next_tick = time.monotonic()
    while running:
        mpath = _pick_metrics_file()
        try:
            st = os.stat(mpath)
            sig = (mpath, st.st_mtime_ns, st.st_ino)
            if sig != last_stat:
                with open(mpath, "r", encoding="utf-8") as f:
                    data = json.load(f)
                cache = data.get("probes") if isinstance(data, dict) and isinstance(data.get("probes"), dict) else {}
                tcache = data.get("traffic") if isinstance(data, dict) and isinstance(data.get("traffic"), dict) else {}
                lcache = data.get("trafficLinks") if isinstance(data, dict) and isinstance(data.get("trafficLinks"), dict) else {}
                last_stat = sig
                perm_warned = False
        except FileNotFoundError:
            cache, tcache, lcache, last_stat = {}, {}, {}, None
        except PermissionError as err:
            if not perm_warned:
                perm_warned = True
                sys.stderr.write(f"[agent-ingest] cannot read {mpath}: {err}\n")
        except Exception:
            pass
        if not emit_tick(cache, emitted, time.time(), last_ts, tcache, lcache):
            break
        next_tick += UPDATE_EVERY
        sleep_s = next_tick - time.monotonic()
        if sleep_s > 0:
            time.sleep(sleep_s)
        else:
            next_tick = time.monotonic()

if __name__ == "__main__":
    main()
