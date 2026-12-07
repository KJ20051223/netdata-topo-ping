#!/usr/bin/env python3
"""Ultra-lightweight zero-fork Netdata external plugin replacing heavy go.d.plugin
for portcheck (TCP) and ping (unprivileged SOCK_DGRAM ICMP).

Install on a low-RAM/1-vCPU Netdata parent (e.g. 512 MiB VPS):
  cp light-probe-plugin.py /usr/local/bin/light-probe-plugin.py
  chmod 755 /usr/local/bin/light-probe-plugin.py
  printf '#!/bin/sh\nexec /usr/bin/python3 /usr/local/bin/light-probe-plugin.py "$@"\n' \
    > /usr/libexec/netdata/plugins.d/light_probe.plugin
  chown root:netdata /usr/libexec/netdata/plugins.d/light_probe.plugin
  chmod 750 /usr/libexec/netdata/plugins.d/light_probe.plugin
  # Then set `go.d = no` and `light_probe = yes` in /etc/netdata/netdata.conf.
"""
import os, re, select, signal, socket, struct, sys, time
from concurrent.futures import ThreadPoolExecutor

UPDATE_EVERY = max(1, int(sys.argv[1])) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 1
PORTCHECK_CONF = os.environ.get("PORTCHECK_CONF", "/etc/netdata/go.d/portcheck.conf")
PING_CONF = os.environ.get("PING_CONF", "/etc/netdata/go.d/ping.conf")
DNS_TTL = 60.0

running = True
def _stop(_sig, _frame):
    global running
    running = False
signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)

def sanitize_id(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", s).strip("_")

def parse_simple_yaml_jobs(path: str):
    if not os.path.exists(path):
        return []
    jobs, cur, in_hosts_list = [], None, False
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            line = raw.split("#", 1)[0].rstrip()
            if not line.strip():
                continue
            stripped = line.lstrip()
            if stripped.startswith("- name:"):
                if cur:
                    jobs.append(cur)
                cur = {"name": stripped.split(":", 1)[1].strip().strip("'\""), "hosts": [], "ports": [], "timeout": 1.0, "packets": 1, "update_every": UPDATE_EVERY}
                in_hosts_list = False
                continue
            if cur is None:
                continue
            if in_hosts_list and stripped.startswith("- "):
                h = stripped[2:].strip().strip("'\"")
                if h:
                    cur["hosts"].append(h)
                continue
            in_hosts_list = False
            if ":" in stripped:
                k, v = (x.strip() for x in stripped.split(":", 1))
                if k == "host":
                    cur["host"] = v.strip("'\"")
                elif k == "hosts":
                    if v.startswith("["):
                        cur["hosts"] = [x.strip().strip("'\"") for x in v.strip("[]").split(",") if x.strip()]
                    else:
                        in_hosts_list = True
                elif k == "ports":
                    cur["ports"] = [int(x.strip()) for x in v.strip("[]").split(",") if x.strip().isdigit()]
                elif k == "timeout":
                    try: cur["timeout"] = max(0.3, min(5.0, float(v)))
                    except Exception: pass
                elif k == "packets":
                    try: cur["packets"] = max(1, min(5, int(v)))
                    except Exception: pass
                elif k == "update_every":
                    try: cur["update_every"] = max(1, int(v))
                    except Exception: pass
    if cur:
        jobs.append(cur)
    return jobs

_dns_cache = {}
def resolve_ipv4(host: str):
    now = time.monotonic()
    ent = _dns_cache.get(host)
    if ent and now - ent[1] < DNS_TTL:
        return ent[0]
    try:
        ip = socket.gethostbyname(host)
        _dns_cache[host] = (ip, now)
        return ip
    except Exception:
        return ent[0] if ent else None

def tcp_probe(host: str, port: int, timeout: float):
    ip = resolve_ipv4(host)
    if not ip:
        return "failed", None
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        s.connect((ip, port))
        return "success", (time.perf_counter() - t0) * 1000.0
    except socket.timeout:
        return "timeout", None
    except Exception:
        return "failed", None
    finally:
        try: s.close()
        except Exception: pass

def icmp_probe(host: str, count: int, timeout: float, seq_base: int):
    ip = resolve_ipv4(host)
    if not ip:
        return count, 0, []
    rtts, sent, s = [], 0, None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        s.setblocking(False)
        for i in range(count):
            seq = (seq_base + i) & 0xFFFF
            pkt = struct.pack("!BBHHH", 8, 0, 0, 0, seq) + b"ndlightprobe"
            t0 = time.perf_counter()
            s.sendto(pkt, (ip, 0))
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
                    if typ == 0 and rseq == seq:
                        rtts.append((time.perf_counter() - t0) * 1000.0)
                        break
    except Exception:
        pass
    finally:
        if s:
            try: s.close()
            except Exception: pass
    return sent, len(rtts), rtts

def emit_charts(pc_jobs, ping_jobs):
    out = []
    for j in pc_jobs:
        name, ue = j["name"], j["update_every"]
        for port in j["ports"]:
            out.append(f"CHART portcheck_{name}.port_{port}_status '' 'TCP Check Status' 'boolean' 'status' 'portcheck.status' line 70000 {ue}")
            out.append("DIMENSION success success absolute 1 1")
            out.append("DIMENSION failed failed absolute 1 1")
            out.append("DIMENSION timeout timeout absolute 1 1")
            out.append(f"CHART portcheck_{name}.port_{port}_connection_latency '' 'TCP Connection Latency' 'ms' 'latency' 'portcheck.latency' line 70001 {ue}")
            out.append("DIMENSION time time absolute 1 1000")
    for j in ping_jobs:
        name, ue = j["name"], j["update_every"]
        for host in j["hosts"]:
            hid = sanitize_id(host)
            out.append(f"CHART ping_{name}.host_packets_{hid} '' 'Ping Packets' 'packets' 'packets' 'ping.host_packets' line 70010 {ue}")
            out.append("DIMENSION received received absolute 1 1")
            out.append("DIMENSION sent sent absolute 1 1")
            out.append(f"CHART ping_{name}.host_rtt_{hid} '' 'Ping RTT' 'milliseconds' 'rtt' 'ping.host_rtt' area 70011 {ue}")
            out.append("DIMENSION min min absolute 1 1000")
            out.append("DIMENSION max max absolute 1 1000")
            out.append("DIMENSION avg avg absolute 1 1000")
    sys.stdout.write("\n".join(out) + "\n")
    sys.stdout.flush()

def main():
    pc_jobs = parse_simple_yaml_jobs(PORTCHECK_CONF)
    ping_jobs = parse_simple_yaml_jobs(PING_CONF)
    if not pc_jobs and not ping_jobs:
        sys.stderr.write("light_probe: no jobs found, exiting\n")
        sys.exit(0)
    emit_charts(pc_jobs, ping_jobs)
    pool = ThreadPoolExecutor(max_workers=max(2, min(8, len(pc_jobs) + len(ping_jobs))))
    seq, now = 1, time.monotonic()
    for j in pc_jobs + ping_jobs:
        j["next_run"] = now
    while running:
        now = time.monotonic()
        earliest = min(j["next_run"] for j in pc_jobs + ping_jobs)
        if earliest > now:
            time.sleep(min(earliest - now, 1.0))
            continue
        futs_pc, futs_ping = [], []
        for j in pc_jobs:
            if j["next_run"] <= now + 0.05:
                j["next_run"] = now + j["update_every"]
                for port in j["ports"]:
                    futs_pc.append((j["name"], port, pool.submit(tcp_probe, j.get("host", ""), port, j["timeout"])))
        for j in ping_jobs:
            if j["next_run"] <= now + 0.05:
                j["next_run"] = now + j["update_every"]
                for host in j["hosts"]:
                    cnt = min(2, j.get("packets", 1))
                    futs_ping.append((j["name"], sanitize_id(host), pool.submit(icmp_probe, host, cnt, min(0.8, j["timeout"]), seq)))
                    seq = (seq + cnt) & 0x7FFF
        lines = []
        for name, port, fut in futs_pc:
            st, dt_ms = fut.result()
            lines.append(f"BEGIN portcheck_{name}.port_{port}_status")
            lines.append(f"SET success = {1 if st == 'success' else 0}")
            lines.append(f"SET failed = {1 if st == 'failed' else 0}")
            lines.append(f"SET timeout = {1 if st == 'timeout' else 0}")
            lines.append("END")
            if dt_ms is not None:
                lines.append(f"BEGIN portcheck_{name}.port_{port}_connection_latency")
                lines.append(f"SET time = {int(round(dt_ms * 1000))}")
                lines.append("END")
        for name, hid, fut in futs_ping:
            sent, rcv, rtts = fut.result()
            lines.append(f"BEGIN ping_{name}.host_packets_{hid}")
            lines.append(f"SET received = {rcv}")
            lines.append(f"SET sent = {sent}")
            lines.append("END")
            if rtts:
                lines.append(f"BEGIN ping_{name}.host_rtt_{hid}")
                lines.append(f"SET min = {int(round(min(rtts) * 1000))}")
                lines.append(f"SET max = {int(round(max(rtts) * 1000))}")
                lines.append(f"SET avg = {int(round((sum(rtts) / len(rtts)) * 1000))}")
                lines.append("END")
        try:
            sys.stdout.write("\n".join(lines) + "\n")
            sys.stdout.flush()
        except BrokenPipeError:
            break
    pool.shutdown(wait=False)

if __name__ == "__main__":
    main()
