#!/usr/bin/env python3
"""Ultra-lightweight zero-fork Netdata external plugin replacing heavy go.d.plugin
for portcheck (TCP IPv4/IPv6) and ping (unprivileged SOCK_DGRAM ICMPv4/ICMPv6).

Prerequisites for unprivileged ICMP on Linux (Ubuntu/Debian) — restrict to netdata group GID:
  GID=$(getent group netdata | cut -d: -f3)
  sysctl -w net.ipv4.ping_group_range="${GID} ${GID}"

Install:
  cp light-probe-plugin.py /usr/local/bin/light-probe-plugin.py
  chmod 755 /usr/local/bin/light-probe-plugin.py
  printf '#!/bin/sh\nexec /usr/bin/python3 /usr/local/bin/light-probe-plugin.py "$@"\n' \
    > /usr/libexec/netdata/plugins.d/light_probe.plugin
  chown root:netdata /usr/libexec/netdata/plugins.d/light_probe.plugin
  chmod 750 /usr/libexec/netdata/plugins.d/light_probe.plugin
  # In /etc/netdata/netdata.conf set: go.d = no, light_probe = yes
  # Reload config without restarting Netdata: pkill -HUP -f light-probe-plugin.py
"""
import ipaddress, os, re, select, signal, socket, struct, sys, threading, time
from concurrent.futures import ThreadPoolExecutor

UPDATE_EVERY = max(1, int(sys.argv[1])) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 1
PORTCHECK_CONF = os.environ.get("PORTCHECK_CONF", "/etc/netdata/go.d/portcheck.conf")
PING_CONF = os.environ.get("PING_CONF", "/etc/netdata/go.d/ping.conf")
BLOCK_PRIVATE = os.environ.get("BLOCK_PRIVATE_IPS", "1") != "0"
DNS_TTL = 60.0
DNS_STALE_MAX = 300.0
MAX_WORKERS = max(6, min(32, int(os.environ.get("LIGHT_PROBE_WORKERS", "12"))))
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
NAT64_NETS = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))
RFC1918_NETS = (ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"), ipaddress.ip_network("192.168.0.0/16"))
ULA_NET = ipaddress.ip_network("fc00::/7")
_allow_private = not BLOCK_PRIVATE

running, reload_flag = True, False
_stdout_lock = threading.Lock()
_inflight_lock = threading.Lock()
_perm_warned = False
_blocked_warned = set()

def _stop(_sig, _frame):
    global running
    running = False

def _reload(_sig, _frame):
    global reload_flag
    reload_flag = True

signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)
if hasattr(signal, "SIGHUP"):
    signal.signal(signal.SIGHUP, _reload)

def sanitize_id(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", s).strip("_")

def sanitize_job_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", s).strip("_")

def parse_duration_sec(val: str, default: float) -> float:
    s = str(val or "").strip().lower()
    if s.endswith("ms"):
        try: return max(0.0, float(s[:-2]) / 1000.0)
        except Exception: return default
    if s.endswith("s"):
        s = s[:-1]
    try: return max(0.0, float(s))
    except Exception: return default

def parse_simple_yaml_jobs(path: str):
    if not os.path.exists(path):
        return []
    jobs, cur, list_key = [], None, None
    item_indent, jobs_indent, in_jobs = None, None, False
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            line = raw.split("#", 1)[0].rstrip()
            if not line.strip():
                continue
            indent = len(line) - len(line.lstrip())
            stripped = line.lstrip()
            if re.match(r"^jobs\s*:", stripped):
                jobs_indent, in_jobs, list_key = indent, True, None
                continue
            if in_jobs and jobs_indent is not None and indent <= jobs_indent and not stripped.startswith("- "):
                if cur and cur.get("name"):
                    jobs.append(cur)
                cur, list_key, in_jobs = None, None, False
                continue
            if stripped.startswith("- "):
                if list_key and item_indent is not None and indent > item_indent:
                    val = stripped[2:].strip().strip("'\"")
                    if list_key == "hosts" and val:
                        cur["hosts"].append(val)
                    elif list_key == "ports" and val.isdigit():
                        pv = int(val)
                        if 1 <= pv <= 65535:
                            cur["ports"].append(pv)
                    continue
                if cur and cur.get("name"):
                    jobs.append(cur)
                cur = {"name": "", "hosts": [], "ports": [], "timeout": 2.0, "packets": 1, "interval": 0.1, "update_every": UPDATE_EVERY}
                item_indent, list_key = indent, None
                stripped = stripped[2:].lstrip()
            if cur is None or ":" not in stripped:
                continue
            list_key = None
            k, v = (x.strip() for x in stripped.split(":", 1))
            if k == "name":
                cur["name"] = sanitize_job_name(v.strip("'\""))
            elif k == "host":
                cur["host"] = v.strip("'\"")
            elif k == "hosts":
                if v.startswith("["):
                    cur["hosts"] = [x.strip().strip("'\"") for x in v.strip("[]").split(",") if x.strip()]
                else:
                    list_key = "hosts"
            elif k == "ports":
                if v.startswith("["):
                    cur["ports"] = [int(x.strip()) for x in v.strip("[]").split(",") if x.strip().isdigit() and 1 <= int(x.strip()) <= 65535]
                else:
                    list_key = "ports"
            elif k == "timeout":
                cur["timeout"] = max(0.3, min(5.0, parse_duration_sec(v, 2.0)))
            elif k == "packets":
                try: cur["packets"] = max(1, min(10, int(v)))
                except Exception: pass
            elif k == "interval":
                cur["interval"] = min(1.0, parse_duration_sec(v, 0.1))
            elif k == "update_every":
                try: cur["update_every"] = max(1, int(v))
                except Exception: pass
    if cur and cur.get("name"):
        jobs.append(cur)
    return jobs

_dns_cache = {}
_dns_lock = threading.Lock()

def _read_allow_private_marker() -> bool:
    for p in (PORTCHECK_CONF, PING_CONF):
        try:
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                if "# TOPO-ALLOW-PRIVATE: 1" in f.read(65536):
                    return True
        except OSError:
            pass
    return False

def _is_blocked_ip(addr: str) -> bool:
    allow_priv = (not BLOCK_PRIVATE) or _allow_private
    try:
        ip = ipaddress.ip_address(addr)
        for attr in ("ipv4_mapped", "sixtofour"):
            sub = getattr(ip, attr, None)
            if sub is not None and _is_blocked_ip(str(sub)):
                return True
        teredo = getattr(ip, "teredo", None)
        if isinstance(teredo, tuple) and any(sub is not None and _is_blocked_ip(str(sub)) for sub in teredo):
            return True
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
            return True
        if ip.version == 6 and any(ip in net for net in NAT64_NETS):
            return True
        if allow_priv:
            if ip.version == 4 and (ip in CGNAT_NET or any(ip in net for net in RFC1918_NETS)):
                return False
            if ip.version == 6 and ip in ULA_NET:
                return False
        if not ip.is_global or ip.is_private:
            return True
        if ip.version == 4 and ip in CGNAT_NET:
            return True
        return False
    except ValueError:
        return True

def resolve_target(host: str):
    now = time.monotonic()
    with _dns_lock:
        ent = _dns_cache.get(host)
        if ent and now - ent[2] < DNS_TTL:
            return ent[0], ent[1]
    try:
        infos = socket.getaddrinfo(host, None, 0, socket.SOCK_STREAM)
        # Prefer IPv4 if both exist, else IPv6
        infos.sort(key=lambda x: 0 if x[0] == socket.AF_INET else 1)
        blocked_addr = None
        for fam, _, _, _, sockaddr in infos:
            addr = sockaddr[0]
            if not _is_blocked_ip(addr):
                with _dns_lock:
                    _dns_cache[host] = (fam, addr, now)
                return fam, addr
            blocked_addr = blocked_addr or addr
        if blocked_addr:
            if host not in _blocked_warned:
                _blocked_warned.add(host)
                sys.stderr.write(f"light_probe: blocked non-public target {host} ({blocked_addr}); set BLOCK_PRIVATE_IPS=0 to allow private/VPN targets\n")
            return None, None
    except Exception:
        pass
    if ent and (now - ent[2]) <= DNS_STALE_MAX:
        return ent[0], ent[1]
    if ent:
        with _dns_lock:
            _dns_cache.pop(host, None)
    return None, None

def tcp_probe(host: str, port: int, timeout: float):
    fam, ip = resolve_target(host)
    if not ip:
        return "failed", None
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        s.connect((ip, port) if fam == socket.AF_INET else (ip, port, 0, 0))
        return "success", (time.perf_counter() - t0) * 1000.0
    except socket.timeout:
        return "timeout", None
    except Exception:
        return "failed", None
    finally:
        try: s.close()
        except Exception: pass

def icmp_probe(host: str, count: int, timeout: float, interval: float, seq_base: int):
    global _perm_warned
    fam, ip = resolve_target(host)
    if not ip:
        return count, 0, []
    is_v6 = (fam == socket.AF_INET6)
    proto = socket.IPPROTO_ICMPV6 if is_v6 else socket.IPPROTO_ICMP
    req_type, rep_type = (128, 129) if is_v6 else (8, 0)
    rtts, sent, s = [], 0, None
    try:
        s = socket.socket(fam, socket.SOCK_DGRAM, proto)
        s.setblocking(False)
        for i in range(count):
            if i > 0 and interval > 0:
                time.sleep(interval)
            seq = (seq_base + i) & 0xFFFF
            pkt = struct.pack("!BBHHH", req_type, 0, 0, 0, seq) + b"ndlightprobe"
            t0 = time.perf_counter()
            s.sendto(pkt, (ip, 0, 0, 0) if is_v6 else (ip, 0))
            sent += 1
            deadline = t0 + timeout
            while True:
                rem = deadline - time.perf_counter()
                if rem <= 0:
                    break
                r, _, _ = select.select([s], [], [], rem)
                if not r:
                    break
                data, _ = s.recvfrom(512)
                if len(data) >= 8:
                    typ, _c, _ck, _id, rseq = struct.unpack("!BBHHH", data[:8])
                    if typ == rep_type and rseq == seq:
                        rtts.append((time.perf_counter() - t0) * 1000.0)
                        break
    except PermissionError:
        if not _perm_warned:
            _perm_warned = True
            sys.stderr.write("light_probe: SOCK_DGRAM ICMP denied; run: GID=$(getent group netdata | cut -d: -f3); sysctl -w net.ipv4.ping_group_range=\"$GID $GID\"\n")
    except Exception:
        pass
    finally:
        if s:
            try: s.close()
            except Exception: pass
    return sent, len(rtts), rtts

def _write_lines(lines):
    global running
    if not lines:
        return True
    try:
        with _stdout_lock:
            sys.stdout.write("\n".join(lines) + "\n")
            sys.stdout.flush()
        return True
    except (BrokenPipeError, OSError):
        running = False
        return False

def emit_charts(pc_jobs, ping_jobs, emitted):
    out, active = [], set()
    for j in pc_jobs:
        name, ue = j["name"], j["update_every"]
        for port in j["ports"]:
            cid = f"portcheck_{name}.port_{port}_status"
            cid_lat = f"portcheck_{name}.port_{port}_connection_latency"
            active.update((cid, cid_lat))
            c1 = f"CHART {cid} '' 'TCP Check Status' 'boolean' 'status' 'portcheck.status' line 70000 {ue}"
            c2 = f"CHART {cid_lat} '' 'TCP Connection Latency' 'ms' 'latency' 'portcheck.latency' line 70001 {ue}"
            if emitted.get(cid) != c1:
                emitted[cid], emitted[cid_lat] = c1, c2
                out += [
                    c1,
                    "DIMENSION success success absolute 1 1",
                    "DIMENSION failed failed absolute 1 1",
                    "DIMENSION timeout timeout absolute 1 1",
                    c2,
                    "DIMENSION time time absolute 1 1000",
                ]
    for j in ping_jobs:
        name, ue = j["name"], j["update_every"]
        for host in j["hosts"]:
            hid = sanitize_id(host)
            cid = f"ping_{name}.host_packets_{hid}"
            cid_rtt = f"ping_{name}.host_rtt_{hid}"
            active.update((cid, cid_rtt))
            c1 = f"CHART {cid} '' 'Ping Packets' 'packets' 'packets' 'ping.host_packets' line 70010 {ue}"
            c2 = f"CHART {cid_rtt} '' 'Ping RTT' 'milliseconds' 'rtt' 'ping.host_rtt' area 70011 {ue}"
            if emitted.get(cid) != c1:
                emitted[cid], emitted[cid_rtt] = c1, c2
                out += [
                    c1,
                    "DIMENSION received received absolute 1 1",
                    "DIMENSION sent sent absolute 1 1",
                    c2,
                    "DIMENSION min min absolute 1 1000",
                    "DIMENSION max max absolute 1 1000",
                    "DIMENSION avg avg absolute 1 1000",
                ]
    for old_cid in list(emitted.keys()):
        if old_cid not in active:
            out.append(emitted.pop(old_cid) + " 'obsolete'")
    return _write_lines(out)

def _run_pc(name, port, host, timeout, inflight, key):
    try:
        st, dt_ms = tcp_probe(host, port, timeout)
        lines = [
            f"BEGIN portcheck_{name}.port_{port}_status",
            f"SET success = {1 if st == 'success' else 0}",
            f"SET failed = {1 if st == 'failed' else 0}",
            f"SET timeout = {1 if st == 'timeout' else 0}",
            "END",
        ]
        if dt_ms is not None:
            lines += [f"BEGIN portcheck_{name}.port_{port}_connection_latency", f"SET time = {int(round(dt_ms * 1000))}", "END"]
        _write_lines(lines)
    finally:
        with _inflight_lock:
            inflight.discard(key)

def _run_ping(name, host, hid, cnt, timeout, interval, seq, inflight, key):
    try:
        per_pkt_to = min(timeout, max(0.4, 3.0 / max(1, cnt)))
        sent, rcv, rtts = icmp_probe(host, cnt, per_pkt_to, interval, seq)
        lines = [f"BEGIN ping_{name}.host_packets_{hid}", f"SET received = {rcv}", f"SET sent = {sent}", "END"]
        if rtts:
            lines += [
                f"BEGIN ping_{name}.host_rtt_{hid}",
                f"SET min = {int(round(min(rtts) * 1000))}",
                f"SET max = {int(round(max(rtts) * 1000))}",
                f"SET avg = {int(round((sum(rtts) / len(rtts)) * 1000))}",
                "END",
            ]
        _write_lines(lines)
    finally:
        with _inflight_lock:
            inflight.discard(key)

def main():
    global reload_flag, _allow_private
    emitted, inflight = {}, set()
    _allow_private = (not BLOCK_PRIVATE) or _read_allow_private_marker()
    pc_jobs, ping_jobs = parse_simple_yaml_jobs(PORTCHECK_CONF), parse_simple_yaml_jobs(PING_CONF)
    if not emit_charts(pc_jobs, ping_jobs, emitted):
        return
    tcp_pool = ThreadPoolExecutor(max_workers=MAX_WORKERS)
    icmp_pool = ThreadPoolExecutor(max_workers=MAX_WORKERS)
    seq, now = 1, time.monotonic()
    for j in pc_jobs + ping_jobs:
        j["next_run"] = now
    while running:
        if reload_flag:
            reload_flag = False
            _allow_private = (not BLOCK_PRIVATE) or _read_allow_private_marker()
            with _dns_lock:
                _dns_cache.clear()
            _blocked_warned.clear()
            pc_jobs, ping_jobs = parse_simple_yaml_jobs(PORTCHECK_CONF), parse_simple_yaml_jobs(PING_CONF)
            if not emit_charts(pc_jobs, ping_jobs, emitted):
                break
            now = time.monotonic()
            for j in pc_jobs + ping_jobs:
                j["next_run"] = now
        all_jobs = pc_jobs + ping_jobs
        if not all_jobs:
            time.sleep(1.0)
            continue
        now = time.monotonic()
        earliest = min(j["next_run"] for j in all_jobs)
        if earliest > now:
            time.sleep(min(earliest - now, 0.5))
            continue
        for j in pc_jobs:
            if j["next_run"] <= now + 0.05:
                j["next_run"] = now + j["update_every"]
                for port in j["ports"]:
                    k = ("pc", j["name"], port)
                    with _inflight_lock:
                        if k in inflight:
                            continue
                        inflight.add(k)
                    tcp_pool.submit(_run_pc, j["name"], port, j.get("host", ""), j["timeout"], inflight, k)
        for j in ping_jobs:
            if j["next_run"] <= now + 0.05:
                j["next_run"] = now + j["update_every"]
                for host in j["hosts"]:
                    hid, k = sanitize_id(host), ("ping", j["name"], host)
                    with _inflight_lock:
                        if k in inflight:
                            continue
                        inflight.add(k)
                    cnt = j.get("packets", 1)
                    icmp_pool.submit(_run_ping, j["name"], host, hid, cnt, j["timeout"], j.get("interval", 0.1), seq, inflight, k)
                    seq = (seq + cnt) & 0x7FFF
    tcp_pool.shutdown(wait=False)
    icmp_pool.shutdown(wait=False)

if __name__ == "__main__":
    main()
