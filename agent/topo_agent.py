#!/usr/bin/env python3
"""Netdata Topo Ping - Zero-dependency Pull/Push HTTPS Child Probe Agent.

Runs on any Linux node (~8-10 MiB RAM, no Netdata/SSH/inbound port needed):
  1. Polls GET /api/agent/desired over HTTPS (ETag/304) for probe jobs
  2. Executes zero-fork TCP & unprivileged SOCK_DGRAM ICMPv4/v6 probes
  3. Pushes batched results to POST /api/agent/ingest over HTTPS Keep-Alive
"""
import http.client, ipaddress, json, os, select, signal, socket, ssl, struct, sys, threading, time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

PARENT_URL = os.environ.get("TOPO_PARENT_URL", "").rstrip("/")
AGENT_ID = os.environ.get("TOPO_AGENT_ID", "").strip()
AGENT_TOKEN = os.environ.get("TOPO_AGENT_TOKEN", "").strip()
POLL_SEC = max(3.0, float(os.environ.get("TOPO_POLL_SEC", "10")))
PUSH_SEC = max(1.0, float(os.environ.get("TOPO_PUSH_SEC", "1")))
TRAFFIC_IFACE = os.environ.get("TOPO_TRAFFIC_IFACE", "").strip()
BLOCK_PRIVATE = os.environ.get("BLOCK_PRIVATE_IPS", "1") != "0"
MAX_WORKERS = max(6, min(32, int(os.environ.get("TOPO_WORKERS", "12"))))
INSECURE_TLS = os.environ.get("TOPO_INSECURE_TLS", "0") == "1"
DNS_TTL, DNS_STALE_MAX = 60.0, 300.0
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
NAT64_NETS = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))
RFC1918_NETS = (ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"), ipaddress.ip_network("192.168.0.0/16"))
ULA_NET = ipaddress.ip_network("fc00::/7")
_allow_private = not BLOCK_PRIVATE

running = True
def _stop(_s, _f):
    global running
    running = False

signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)

_dns_cache, _dns_lock, _blocked_warned, _perm_warned = {}, threading.Lock(), set(), False
_res_lock, _inflight_lock = threading.Lock(), threading.Lock()
_pending_results, _inflight = {}, set()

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
        infos = sorted(socket.getaddrinfo(host, None, 0, socket.SOCK_STREAM), key=lambda x: 0 if x[0] == socket.AF_INET else 1)
        blocked = None
        for fam, _, _, _, sockaddr in infos:
            addr = sockaddr[0]
            if not _is_blocked_ip(addr):
                with _dns_lock:
                    _dns_cache[host] = (fam, addr, now)
                return fam, addr
            blocked = blocked or addr
        if blocked:
            if host not in _blocked_warned:
                _blocked_warned.add(host)
                sys.stderr.write(f"[topo-agent] blocked non-public target {host} ({blocked}); set BLOCK_PRIVATE_IPS=0 to allow\n")
            return None, None
    except Exception:
        pass
    if ent and (now - ent[2]) <= DNS_STALE_MAX:
        return ent[0], ent[1]
    if ent:
        with _dns_lock:
            _dns_cache.pop(host, None)
    return None, None

def tcp_probe(host: str, port: int, timeout: float = 2.0):
    fam, ip = resolve_target(host)
    if not ip:
        return "failed", None
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        s.connect((ip, port) if fam == socket.AF_INET else (ip, port, 0, 0))
        return "success", round((time.perf_counter() - t0) * 1000.0, 3)
    except socket.timeout:
        return "timeout", None
    except Exception:
        return "failed", None
    finally:
        try: s.close()
        except Exception: pass

def icmp_probe(host: str, count: int, timeout: float, seq_base: int):
    global _perm_warned
    fam, ip = resolve_target(host)
    if not ip:
        return count, 0, []
    is_v6 = (fam == socket.AF_INET6)
    proto = socket.IPPROTO_ICMPV6 if is_v6 else socket.IPPROTO_ICMP
    req_t, rep_t = (128, 129) if is_v6 else (8, 0)
    rtts, sent, s = [], 0, None
    try:
        s = socket.socket(fam, socket.SOCK_DGRAM, proto)
        s.setblocking(False)
        for i in range(count):
            if i > 0:
                time.sleep(0.08)
            seq = (seq_base + i) & 0xFFFF
            pkt = struct.pack("!BBHHH", req_t, 0, 0, 0, seq) + b"ndtopoagent"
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
                    if typ == rep_t and rseq == seq:
                        rtts.append(round((time.perf_counter() - t0) * 1000.0, 3))
                        break
    except PermissionError:
        if not _perm_warned:
            _perm_warned = True
            sys.stderr.write("[topo-agent] SOCK_DGRAM ICMP denied; set net.ipv4.ping_group_range for agent GID\n")
    except Exception:
        pass
    finally:
        if s:
            try: s.close()
            except Exception: pass
    return sent, len(rtts), rtts

class ParentClient:
    def __init__(self, base_url: str, aid: str, token: str):
        u = urlparse(base_url)
        self.scheme = u.scheme or "https"
        self.host = u.hostname or "127.0.0.1"
        self.port = u.port or (443 if self.scheme == "https" else 80)
        self.prefix = u.path.rstrip("/")
        self.headers = {"Authorization": f"Bearer {token}", "X-Agent-Id": aid, "Connection": "keep-alive"}
        self.ssl_ctx = ssl._create_unverified_context() if INSECURE_TLS else ssl.create_default_context()
        self.conn = None

    def _req(self, method: str, path: str, body=None, extra_headers=None):
        hdrs = dict(self.headers)
        if extra_headers:
            hdrs.update(extra_headers)
        raw_body = None
        if body is not None:
            raw_body = json.dumps(body, separators=(",", ":")).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        for attempt in range(2):
            try:
                if self.conn is None:
                    self.conn = http.client.HTTPSConnection(self.host, self.port, timeout=10, context=self.ssl_ctx) if self.scheme == "https" else http.client.HTTPConnection(self.host, self.port, timeout=10)
                self.conn.request(method, self.prefix + path, body=raw_body, headers=hdrs)
                resp = self.conn.getresponse()
                data = resp.read()
                rhdrs = dict(resp.getheaders())
                if resp.status in (301, 302, 307, 308) and attempt == 0:
                    loc = rhdrs.get("Location") or rhdrs.get("location") or ""
                    lu = urlparse(loc)
                    if lu.scheme in ("http", "https") and lu.hostname and lu.hostname.lower() == self.host.lower():
                        self.scheme = lu.scheme
                        self.port = lu.port or (443 if self.scheme == "https" else 80)
                        try: self.conn.close()
                        except Exception: pass
                        self.conn = None
                        continue
                return resp.status, rhdrs, data
            except Exception:
                try:
                    if self.conn: self.conn.close()
                except Exception: pass
                self.conn = None
                if attempt == 1:
                    raise

def _run_tcp_job(job: dict):
    key = job["key"]
    try:
        st, lat = tcp_probe(job.get("host", ""), int(job["port"]), 2.0)
        with _res_lock:
            rec = _pending_results.setdefault(key, {"key": key})
            rec["status"] = st
            if lat is not None:
                rec["latencyMs"] = lat
            else:
                rec.pop("latencyMs", None)
    finally:
        with _inflight_lock:
            _inflight.discard(("tcp", key))

def _run_icmp_job(job: dict, seq: int):
    key = job["key"]
    try:
        cnt = max(1, min(10, int(job.get("packets", 3))))
        per_to = max(0.4, min(2.0, 3.0 / cnt))
        sent, rcv, rtts = icmp_probe(job.get("host", ""), cnt, per_to, seq)
        with _res_lock:
            rec = _pending_results.setdefault(key, {"key": key})
            rec["sent"], rec["received"] = sent, rcv
            if rtts:
                rec["minMs"], rec["maxMs"], rec["avgMs"] = min(rtts), max(rtts), round(sum(rtts) / len(rtts), 3)
            else:
                for fk in ("minMs", "maxMs", "avgMs"):
                    rec.pop(fk, None)
    finally:
        with _inflight_lock:
            _inflight.discard(("icmp", key))

def _detect_default_iface():
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as f:
            for line in f.readlines()[1:]:
                cols = line.split()
                if len(cols) >= 2 and cols[1] == "00000000":
                    return cols[0]
    except Exception:
        pass
    return ""

def _read_iface_bytes(iface: str):
    if iface == "auto":
        iface = _detect_default_iface()
    if not iface:
        return None
    try:
        with open("/proc/net/dev", "r", encoding="utf-8") as f:
            for line in f:
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                if k.strip() == iface:
                    parts = v.split()
                    if len(parts) >= 9:
                        return int(parts[0]), int(parts[8])
    except Exception:
        pass
    return None

def main():
    if not (PARENT_URL and AGENT_ID and AGENT_TOKEN):
        sys.stderr.write("TOPO_PARENT_URL, TOPO_AGENT_ID, TOPO_AGENT_TOKEN are required\n")
        sys.exit(2)
    client = ParentClient(PARENT_URL, AGENT_ID, AGENT_TOKEN)
    tcp_pool = ThreadPoolExecutor(max_workers=MAX_WORKERS)
    icmp_pool = ThreadPoolExecutor(max_workers=MAX_WORKERS)
    jobs, etag, seq = [], "", 1
    next_poll, next_push = 0.0, time.monotonic() + PUSH_SEC
    poll_fail, push_fail = 0, 0
    prev_if = (_read_iface_bytes(TRAFFIC_IFACE), time.monotonic()) if TRAFFIC_IFACE else (None, 0.0)
    print(f"[topo-agent] started id={AGENT_ID} parent={PARENT_URL}", flush=True)
    while running:
        now = time.monotonic()
        if now >= next_poll:
            try:
                st, hdrs, raw = client._req("GET", "/api/agent/desired", extra_headers={"If-None-Match": etag} if etag else None)
                if st == 200:
                    data = json.loads(raw.decode("utf-8"))
                    global _allow_private
                    new_allow = (not BLOCK_PRIVATE) or bool(data.get("allowPrivateIps"))
                    if new_allow != _allow_private:
                        _allow_private = new_allow
                        with _dns_lock:
                            _dns_cache.clear()
                        _blocked_warned.clear()
                    new_jobs = data.get("probes") or []
                    old_next = {j["key"]: j.get("next_run", now) for j in jobs}
                    for j in new_jobs:
                        j["next_run"] = old_next.get(j["key"], now)
                    jobs = new_jobs
                    etag = hdrs.get("ETag") or hdrs.get("etag") or etag
                    poll_fail = 0
                    next_poll = now + POLL_SEC
                    print(f"[topo-agent] synced {len(jobs)} probe(s)", flush=True)
                elif st == 304:
                    poll_fail = 0
                    next_poll = now + POLL_SEC
                else:
                    poll_fail = min(poll_fail + 1, 6)
                    next_poll = now + min(60.0, POLL_SEC * (2 ** poll_fail))
                    sys.stderr.write(f"[topo-agent] poll HTTP {st}, backing off\n")
            except Exception as err:
                poll_fail = min(poll_fail + 1, 6)
                next_poll = now + min(60.0, POLL_SEC * (2 ** poll_fail))
                sys.stderr.write(f"[topo-agent] poll warn: {err}\n")
        for j in jobs:
            if j.get("next_run", 0) <= now + 0.05:
                j["next_run"] = now + max(1, int(j.get("interval", 1)))
                k, mode = j["key"], j.get("mode", "tcp_only")
                if mode in ("tcp", "tcp_only") and j.get("port"):
                    with _inflight_lock:
                        if ("tcp", k) not in _inflight:
                            _inflight.add(("tcp", k))
                            tcp_pool.submit(_run_tcp_job, j)
                if mode in ("tcp", "icmp"):
                    with _inflight_lock:
                        if ("icmp", k) not in _inflight:
                            _inflight.add(("icmp", k))
                            icmp_pool.submit(_run_icmp_job, j, seq)
                            seq = (seq + int(j.get("packets", 3))) & 0x7FFF
        if now >= next_push:
            with _res_lock:
                batch = list(_pending_results.values())
                _pending_results.clear()
            tr_obj = None
            if TRAFFIC_IFACE:
                cur_b = _read_iface_bytes(TRAFFIC_IFACE)
                if cur_b and prev_if[0] and now > prev_if[1]:
                    dt = now - prev_if[1]
                    drx = max(0, cur_b[0] - prev_if[0][0])
                    dtx = max(0, cur_b[1] - prev_if[0][1])
                    tr_obj = {"inKbps": round(drx * 8.0 / 1000.0 / dt, 2), "outKbps": round(dtx * 8.0 / 1000.0 / dt, 2)}
                prev_if = (cur_b, now)
            if batch or tr_obj:
                try:
                    payload = {"ts": int(time.time()), "results": batch}
                    if tr_obj:
                        payload["traffic"] = tr_obj
                    st, _, _ = client._req("POST", "/api/agent/ingest", body=payload)
                    if st in (200, 204):
                        push_fail = 0
                        next_push = now + PUSH_SEC
                    else:
                        push_fail = min(push_fail + 1, 5)
                        next_push = now + min(30.0, PUSH_SEC * (2 ** push_fail))
                        sys.stderr.write(f"[topo-agent] ingest HTTP {st}, backing off\n")
                except Exception as err:
                    push_fail = min(push_fail + 1, 5)
                    next_push = now + min(30.0, PUSH_SEC * (2 ** push_fail))
                    sys.stderr.write(f"[topo-agent] push warn: {err}\n")
            else:
                next_push = now + PUSH_SEC
        time.sleep(0.2)
    tcp_pool.shutdown(wait=False)
    icmp_pool.shutdown(wait=False)

if __name__ == "__main__":
    main()
