#!/usr/bin/env python3
"""Netdata Topo Ping - Lightweight Probe Manager API (/api/probes).

Zero third-party dependencies (Python 3 stdlib only).
Manages Netdata go.d portcheck.conf & ping.conf safely inside marker blocks.
"""
import hmac, http.client, ipaddress, json, os, re, socket, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlencode, urlparse

DATA_DIR = Path(os.environ.get("TOPO_DATA_DIR", "/opt/netdata-topo-api/data"))
AGENTS_FILE = DATA_DIR / "agents.json"
PROBES_FILE = DATA_DIR / "probes.json"
TOPO_FILE = DATA_DIR / "topology.json"
TRAFFIC_FILE = DATA_DIR / "traffic_totals.json"
TRAFFIC_LOCK = threading.Lock()
_TRAFFIC_MEM = None
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
LISTEN_HOST = os.environ.get("LISTEN_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "6367"))
NETDATA_URL = os.environ.get("NETDATA_URL", "http://127.0.0.1:19999")
_ND_PARSED = urlparse(NETDATA_URL)
_ND_HOST = _ND_PARSED.hostname or "127.0.0.1"
_ND_PORT = _ND_PARSED.port or (443 if _ND_PARSED.scheme == "https" else 80)
_ND_SCHEME = _ND_PARSED.scheme or "http"
_ND_TLS = threading.local()
SSH_TIMEOUT = int(os.environ.get("SSH_TIMEOUT", "60"))
ALLOWED_PUBLIC_CONTEXTS = {"portcheck.status|portcheck.latency|ping.host_packets", "ping.host_rtt", "tunnel.traffic"}
ALLOWED_ADMIN_CONTEXTS = set()
PORTCHECK_SCRUB_RE = re.compile(r"(portcheck_[A-Za-z0-9_-]+\.port_)\d{1,5}(_(?:status|connection_latency))")
PING_SCRUB_RE = re.compile(r"(ping_[A-Za-z0-9_-]+\.(?:host_packets|host_rtt)_)[A-Za-z0-9_.-]+")

KEY_RE = re.compile(r"^[a-zA-Z0-9_-]{2,40}$")
HOST_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")
START_MARK = "# --- NETDATA-TOPO-MANAGED-START ---"
END_MARK = "# --- NETDATA-TOPO-MANAGED-END ---"
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
LOCK = threading.Lock()


def load_json(path: Path, default):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def save_json(path: Path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def is_forbidden_ip(ip) -> bool:
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return True
    if ip.version == 4 and ip in CGNAT_NET:
        return True
    return False


def validate_host(host: str) -> str:
    h = (host or "").strip()
    if not h or len(h) > 253 or any(c.isspace() for c in h):
        raise ValueError("Invalid target host")
    try:
        ip = ipaddress.ip_address(h)
        if is_forbidden_ip(ip):
            raise ValueError("Private, loopback, or reserved IP addresses are not allowed")
        return str(ip)
    except ValueError as err:
        if "not allowed" in str(err):
            raise
    if not HOST_RE.match(h) or h.lower() in ("localhost", "localhost.localdomain"):
        raise ValueError("Invalid domain or IP format")
    try:
        infos = socket.getaddrinfo(h, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise ValueError("Domain could not be resolved")
    for info in infos:
        resolved = ipaddress.ip_address(info[4][0])
        if is_forbidden_ip(resolved):
            raise ValueError("Domain resolves to a private or reserved IP")
    return h
def validate_probe(body: dict, agents: list) -> dict:
    key = str(body.get("key", "")).strip()
    if not KEY_RE.match(key):
        raise ValueError("key must be 2-40 chars [a-zA-Z0-9_-]")
    agent = str(body.get("agent", "")).strip()
    if agent not in {a["id"] for a in agents}:
        raise ValueError(f"Unknown agent: {agent}")
    mode = str(body.get("mode", "tcp_only")).strip().lower()
    if mode not in ("tcp", "tcp_only", "icmp"):
        raise ValueError("mode must be tcp, tcp_only, or icmp")
    host = validate_host(body.get("host", ""))
    port = None
    if mode in ("tcp", "tcp_only"):
        try:
            port = int(body.get("port", 443))
        except Exception:
            raise ValueError("Invalid TCP port")
        if not (1 <= port <= 65535):
            raise ValueError("TCP port must be between 1 and 65535")
    name = str(body.get("name", host)).strip()[:40] or host
    role = str(body.get("role", "user")).strip().lower()
    if role not in ("user", "relay", "exit"):
        role = "user"
    flag = str(body.get("flag", "CN")).strip().upper()[:8] or "CN"
    return {"key": key, "agent": agent, "mode": mode, "host": host, "port": port, "name": name, "role": role, "flag": flag}


def render_portcheck_block(probes: list) -> str:
    lines = [START_MARK]
    for p in probes:
        if p["mode"] not in ("tcp", "tcp_only"):
            continue
        lines += [
            f"  - name: {p['key']}",
            f"    host: {p['host']}",
            f"    ports: [{p['port']}]",
            "    timeout: 2",
            "    update_every: 5",
        ]
    lines.append(END_MARK)
    return "\n".join(lines)


def render_ping_block(probes: list) -> str:
    lines = [START_MARK]
    for p in probes:
        if p["mode"] == "tcp_only":
            continue
        lines += [
            f"  - name: {p['key']}",
            f"    hosts:",
            f"      - {p['host']}",
            "    packets: 5",
            "    interval: 200ms",
            "    update_every: 5",
        ]
    lines.append(END_MARK)
    return "\n".join(lines)


def unmanaged_job_names(text: str) -> set:
    pat = re.compile(re.escape(START_MARK) + r"[\s\S]*?" + re.escape(END_MARK))
    stripped = pat.sub("", text or "")
    return set(re.findall(r"(?m)^\s*-\s*name\s*:\s*['\"]?([a-zA-Z0-9_.-]+)['\"]?", stripped))


def merge_yaml(existing: str, block: str) -> str:
    pat = re.compile(re.escape(START_MARK) + r"[\s\S]*?" + re.escape(END_MARK))
    if pat.search(existing):
        return pat.sub(lambda _: block, existing).rstrip() + "\n"
    base = existing.rstrip()
    if not base:
        return "jobs:\n" + block + "\n"
    if not re.search(r"(?m)^jobs\s*:", base):
        return base + "\n\njobs:\n" + block + "\n"
    return base + "\n" + block + "\n"


def ssh_cmd(agent: dict) -> list:
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new"]
    if agent.get("ssh_port"):
        cmd += ["-p", str(agent["ssh_port"])]
    if agent.get("ssh_key"):
        cmd += ["-i", str(agent["ssh_key"])]
    cmd.append(agent["ssh"])
    return cmd


def sync_agent(agent: dict, all_probes: list, check_key: str = None):
    mine = [p for p in all_probes if p["agent"] == agent["id"]]
    cfg_dir = agent.get("netdata_dir", "/etc/netdata/go.d").rstrip("/")
    files = {
        f"{cfg_dir}/portcheck.conf": render_portcheck_block(mine),
        f"{cfg_dir}/ping.conf": render_ping_block(mine),
    }
    is_local = agent.get("type", "local") == "local" or not agent.get("ssh")
    base = [] if is_local else ssh_cmd(agent)
    existing_map = {}
    for path_str in files:
        if is_local:
            fp = Path(path_str)
            existing_map[path_str] = fp.read_text(encoding="utf-8") if fp.exists() else ""
        else:
            r = subprocess.run(base + ["cat", path_str], capture_output=True, text=True, timeout=SSH_TIMEOUT)
            existing_map[path_str] = r.stdout if r.returncode == 0 else ""
        if check_key and check_key in unmanaged_job_names(existing_map[path_str]):
            raise ValueError(f"Key '{check_key}' conflicts with an existing manual Netdata job")
    if is_local:
        Path(cfg_dir).mkdir(parents=True, exist_ok=True)
        for path_str, block in files.items():
            Path(path_str).write_text(merge_yaml(existing_map[path_str], block), encoding="utf-8")
        subprocess.run(["sh", "-c", "pkill -x go.d.plugin || systemctl reload-or-restart netdata"], check=False, timeout=30)
        return
    for path_str, block in files.items():
        merged = merge_yaml(existing_map[path_str], block)
        w = subprocess.run(base + [f"mkdir -p {cfg_dir} && cat > {path_str}"], input=merged, text=True, capture_output=True, timeout=SSH_TIMEOUT)
        if w.returncode != 0:
            raise RuntimeError(f"SSH write failed ({agent['id']}:{path_str}): {w.stderr.strip()}")
    subprocess.run(base + ["pkill -x go.d.plugin || systemctl reload-or-restart netdata"], check=False, timeout=SSH_TIMEOUT)
def mask_host(h: str) -> str:
    return "已脱敏" if str(h or "").strip() else ""


def scrub_netdata_str(s: str) -> str:
    return PING_SCRUB_RE.sub(r"\g<1>target", PORTCHECK_SCRUB_RE.sub(r"\g<1>0\g<2>", s))


def scrub_obj(obj):
    if isinstance(obj, str):
        return scrub_netdata_str(obj)
    if isinstance(obj, list):
        return [scrub_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {k: scrub_obj(v) for k, v in obj.items()}
    return obj


def scrub_netdata_payload(data: dict) -> dict:
    if not isinstance(data, dict):
        return data
    summary = data.get("summary")
    if isinstance(summary, dict):
        summary["labels"] = []
        if isinstance(summary.get("nodes"), list):
            summary["nodes"] = [{k: n[k] for k in ("mg", "nm", "ni", "nd") if k in n} for n in summary["nodes"] if isinstance(n, dict)]
        for key in ("instances", "contexts", "dimensions"):
            if key in summary:
                summary[key] = scrub_obj(summary[key])
    if isinstance(data.get("result"), dict) and "labels" in data["result"]:
        data["result"]["labels"] = scrub_obj(data["result"]["labels"])
    for sec in ("db", "view"):
        if isinstance(data.get(sec), dict) and "dimensions" in data[sec]:
            data[sec]["dimensions"] = scrub_obj(data[sec]["dimensions"])
    return data


def fetch_netdata_raw(query_str: str, timeout: int = 15) -> bytes:
    """Fetch Netdata /api/v3/data over a thread-local persistent HTTP keep-alive connection."""
    path = f"/api/v3/data?{query_str}"
    conn_cls = http.client.HTTPSConnection if _ND_SCHEME == "https" else http.client.HTTPConnection
    for attempt in range(2):
        conn = getattr(_ND_TLS, "conn", None)
        if conn is None:
            conn = conn_cls(_ND_HOST, _ND_PORT, timeout=timeout)
            _ND_TLS.conn = conn
        try:
            conn.request("GET", path, headers={"Connection": "keep-alive"})
            resp = conn.getresponse()
            body = resp.read()
            if resp.status != 200:
                raise RuntimeError(f"Netdata HTTP {resp.status}")
            return body
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
            _ND_TLS.conn = None
            if attempt == 1:
                raise


def scrub_netdata_fast_bytes(raw_bytes: bytes) -> bytes:
    """Fast path: splice out the large numeric result.data matrix in C-speed before json.loads
    so Python only parses/dumps ~4 KB of metadata instead of ~160 KB of floats."""
    text = raw_bytes.decode("utf-8", "replace")
    idx_res = text.find('"result":{')
    idx_data = text.find('"data":[', idx_res) if idx_res != -1 else -1
    if idx_data != -1:
        arr_start = idx_data + 7
        candidates = [p for p in (text.find('],"', arr_start), text.find(']}', arr_start)) if p != -1]
        if candidates:
            arr_end = min(candidates) + 1
            data_slice = text[arr_start:arr_end]
            if '"' not in data_slice and "{" not in data_slice:
                placeholder = '"__DATA_SLICE_PLACEHOLDER__"'
                reduced = text[:arr_start] + placeholder + text[arr_end:]
                try:
                    obj = scrub_netdata_payload(json.loads(reduced))
                    out = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
                    return out.replace(placeholder, data_slice, 1).encode("utf-8")
                except Exception:
                    pass
    return json.dumps(scrub_netdata_payload(json.loads(text)), ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def sanitize_public_topology(topo):
    if not isinstance(topo, dict):
        return topo
    out = json.loads(json.dumps(topo))
    for n in out.get("nodes", []):
        if isinstance(n, dict) and isinstance(n.get("subtitle"), str) and ("." in n["subtitle"] or "*" in n["subtitle"]):
            n["subtitle"] = ""
    for e in out.get("edges", []):
        if isinstance(e, dict) and isinstance(e.get("ipMask"), str) and "." in e["ipMask"]:
            e["ipMask"] = "已脱敏"
    return out


def public_agents(agents: list) -> list:
    return [{"id": a["id"], "name": a.get("name", a["id"])} for a in agents]


def public_meta_probes(probes: list) -> list:
    return [{
        "key": p["key"], "agent": p["agent"], "mode": p.get("mode", "tcp"),
        "name": p.get("name", p["key"]), "role": p.get("role", "user"),
        "flag": p.get("flag", "CN"), "ipMask": mask_host(p.get("host", ""))
    } for p in probes]


def _query_traffic_sum(after_ts: int, before_ts: int):
    qs = urlencode({
        "contexts": "tunnel.traffic", "after": str(after_ts), "before": str(before_ts),
        "points": "1", "group_by": "instance,dimension", "time_group": "sum",
        "tier": "0", "options": "unaligned|minify"
    })
    d = json.loads(fetch_netdata_raw(qs, timeout=15).decode("utf-8", "replace"))
    nodes = {n["mg"]: n["nm"] for n in d.get("summary", {}).get("nodes", []) if isinstance(n, dict) and "mg" in n}
    labels = d.get("result", {}).get("labels", [])
    rows = d.get("result", {}).get("data", [])
    delta = {}
    for ci, lbl in enumerate(labels):
        if ci == 0 or not isinstance(lbl, str) or "@" not in lbl:
            continue
        dim_inst, mg = lbl.split("@", 1)
        if "," not in dim_inst:
            continue
        dim, inst = dim_inst.split(",", 1)
        if dim not in ("in", "out") or not inst.startswith("tunnel."):
            continue
        key = f"{inst[7:]}@{nodes.get(mg, mg[:8])}"
        s = 0.0
        for r in rows:
            cell = r[ci] if ci < len(r) else None
            v = cell[0] if isinstance(cell, list) else cell
            if isinstance(v, (int, float)):
                s += abs(v) * 125.0
        if s > 0:
            rec = delta.setdefault(key, {"in": 0.0, "out": 0.0})
            rec[dim] += s
    db = d.get("db") or {}
    view = d.get("view") or {}
    return int(db.get("first_entry") or 0), int(view.get("before") or before_ts), delta


def sync_traffic_totals():
    global _TRAFFIC_MEM
    now_end = int(time.time()) - 5
    with TRAFFIC_LOCK:
        st = _TRAFFIC_MEM if _TRAFFIC_MEM is not None else load_json(TRAFFIC_FILE, None)
        if not isinstance(st, dict) or not isinstance(st.get("byTunnel"), dict):
            # First run: seed from earliest Netdata dbengine entry
            fe, _, _ = _query_traffic_sum(now_end - 60, now_end)
            seed_start = fe if fe and fe < now_end else (now_end - 60)
            _, end_ts, delta = _query_traffic_sum(seed_start, now_end)
            st = {"sinceTs": seed_start, "lastTs": end_ts, "byTunnel": {}}
        else:
            last_ts = int(st.get("lastTs") or 0)
            if now_end <= last_ts:
                _TRAFFIC_MEM = st
                return st
            _, end_ts, delta = _query_traffic_sum(last_ts + 1, now_end)
            st["lastTs"] = max(last_ts, end_ts)
        by_t = st["byTunnel"]
        for k, d in delta.items():
            cur = by_t.setdefault(k, {"inBytes": 0.0, "outBytes": 0.0})
            cur["inBytes"] = round(cur.get("inBytes", 0.0) + d["in"], 1)
            cur["outBytes"] = round(cur.get("outBytes", 0.0) + d["out"], 1)
        by_h = {}
        for k, v in by_t.items():
            host = k.rsplit("@", 1)[1] if "@" in k else "local"
            h = by_h.setdefault(host, {"inBytes": 0.0, "outBytes": 0.0, "totalBytes": 0.0})
            h["inBytes"] = round(h["inBytes"] + v["inBytes"], 1)
            h["outBytes"] = round(h["outBytes"] + v["outBytes"], 1)
            h["totalBytes"] = round(h["inBytes"] + h["outBytes"], 1)
        st["byHost"] = by_h
        st["updatedTs"] = int(time.time())
        save_json(TRAFFIC_FILE, st)
        _TRAFFIC_MEM = st
        return st


def get_traffic_totals_public():
    if "tunnel.traffic" not in ALLOWED_PUBLIC_CONTEXTS:
        return None
    with TRAFFIC_LOCK:
        st = _TRAFFIC_MEM if _TRAFFIC_MEM is not None else load_json(TRAFFIC_FILE, None)
    if not isinstance(st, dict) or not st.get("byHost"):
        return None
    return {
        "sinceTs": st.get("sinceTs"), "updatedTs": st.get("updatedTs"),
        "byHost": st.get("byHost", {}),
        "byTunnel": {k: {"inBytes": v.get("inBytes", 0), "outBytes": v.get("outBytes", 0),
                         "totalBytes": round(v.get("inBytes", 0) + v.get("outBytes", 0), 1)}
                     for k, v in (st.get("byTunnel") or {}).items()}
    }


def _traffic_bg_loop():
    while True:
        try:
            sync_traffic_totals()
        except Exception as err:
            sys.stderr.write(f"[netdata-topo-api] traffic sync warn: {err}\n")
        time.sleep(60)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        # Skip noisy 200 logs on high-frequency read endpoints; always log errors & admin ops
        if len(args) >= 2 and str(args[1]) == "200" and str(args[0]).startswith(("GET /api/v3/data", "GET /api/probes/meta")):
            return
        sys.stderr.write(f"[netdata-topo-api] {self.address_string()} {fmt % args}\n")

    def send_json(self, code: int, obj: dict):
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def check_auth(self) -> bool:
        if not ADMIN_TOKEN:
            self.send_json(500, {"ok": False, "error": "ADMIN_TOKEN not configured"})
            return False
        if not hmac.compare_digest(self.headers.get("Authorization", ""), f"Bearer {ADMIN_TOKEN}"):
            self.send_json(401, {"ok": False, "error": "Unauthorized"})
            return False
        return True

    def handle_netdata_data(self, parsed_url):
        qs = parse_qs(parsed_url.query, keep_blank_values=False)
        contexts = (qs.get("contexts") or [""])[0].strip()
        if contexts in ALLOWED_ADMIN_CONTEXTS:
            if not self.check_auth():
                return
        elif contexts not in ALLOWED_PUBLIC_CONTEXTS:
            return self.send_json(403, {"ok": False, "error": "Forbidden context"})
        try:
            after = int((qs.get("after") or ["-300"])[0])
            points = int((qs.get("points") or ["300"])[0])
        except ValueError:
            return self.send_json(400, {"ok": False, "error": "Invalid range"})
        if after == -86400 and contexts == "tunnel.traffic" and points == 3:
            pass
        elif after not in {-30, -60, -300, -1800, -3600, -21600} or points not in {3, 30, 60, 90, 120, 300, 360, 720, 4320}:
            return self.send_json(403, {"ok": False, "error": "Range not allowed"})
        points = min(points, 720)
        group_by = (qs.get("group_by") or ["instance,dimension"])[0]
        if group_by not in {"instance,dimension", "dimension,instance", "instance", "dimension"}:
            group_by = "instance,dimension"
        time_group = (qs.get("time_group") or ["avg"])[0]
        if time_group not in {"avg", "min", "max", "sum"}:
            time_group = "avg"
        tier = (qs.get("tier") or ["0"])[0]
        if tier not in {"0", "1", "2"}:
            tier = "0"
        options = (qs.get("options") or ["minify"])[0]
        if options not in {"minify", ""}:
            options = "minify"
        clean_params = {
            "contexts": contexts, "after": str(after), "points": str(points),
            "group_by": group_by, "time_group": time_group, "tier": tier
        }
        if options:
            clean_params["options"] = options
        if (qs.get("format") or [""])[0] in {"json2", "json"}:
            clean_params["format"] = qs["format"][0]
        try:
            raw_upstream = fetch_netdata_raw(urlencode(clean_params), timeout=15)
            raw = scrub_netdata_fast_bytes(raw_upstream) if contexts in ALLOWED_PUBLIC_CONTEXTS else raw_upstream
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            if contexts in ALLOWED_ADMIN_CONTEXTS:
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Accel-Expires", "0")
            else:
                ttl = 60 if after <= -86400 else (5 if after <= -1800 else 1)
                self.send_header("Cache-Control", f"public, max-age={ttl}")
                self.send_header("X-Accel-Expires", str(ttl))
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        except Exception as err:
            self.send_json(502, {"ok": False, "error": f"upstream error: {err.__class__.__name__}"})

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/api/v3/data":
            return self.handle_netdata_data(parsed)
        if path == "/api/probes/meta":
            with LOCK:
                agents, probes = load_json(AGENTS_FILE, []), load_json(PROBES_FILE, [])
                topology = sanitize_public_topology(load_json(TOPO_FILE, None))
            return self.send_json(200, {
                "ok": True, "agents": public_agents(agents), "probes": public_meta_probes(probes),
                "topology": topology, "trafficTotals": get_traffic_totals_public()
            })
        if path != "/api/probes":
            return self.send_json(404, {"ok": False, "error": "Not found"})
        if not self.check_auth():
            return
        with LOCK:
            agents, probes = load_json(AGENTS_FILE, []), load_json(PROBES_FILE, [])
        self.send_json(200, {"ok": True, "agents": public_agents(agents), "probes": probes})

    def do_POST(self):
        path = urlparse(self.path).path
        if not self.check_auth():
            return
        length = min(65536, int(self.headers.get("Content-Length", "0") or "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}") if length else {}
        if path == "/api/probes/traffic/reset":
            global _TRAFFIC_MEM
            now_ts = int(time.time())
            with TRAFFIC_LOCK:
                _TRAFFIC_MEM = {"sinceTs": now_ts, "lastTs": now_ts, "updatedTs": now_ts, "byTunnel": {}, "byHost": {}}
                save_json(TRAFFIC_FILE, _TRAFFIC_MEM)
            return self.send_json(200, {"ok": True, "reset": True, "sinceTs": now_ts})
        if path == "/api/probes/topology":
            # Admin-only: persist frontend topology (node names / notes / layout) for all visitors
            if not isinstance(body, dict) or not isinstance(body.get("nodes"), list) or not isinstance(body.get("edges"), list):
                return self.send_json(400, {"ok": False, "error": "Invalid topology"})
            if len(body["nodes"]) > 64 or len(body["edges"]) > 128:
                return self.send_json(400, {"ok": False, "error": "Too many nodes or edges"})
            with LOCK:
                save_json(TOPO_FILE, body)
            return self.send_json(200, {"ok": True, "saved": True})
        if path == "/api/probes/sync":
            target = body.get("agent")
            try:
                with LOCK:
                    agents, probes = load_json(AGENTS_FILE, []), load_json(PROBES_FILE, [])
                    chosen = [a for a in agents if not target or a["id"] == target]
                    for a in chosen:
                        sync_agent(a, probes)
                return self.send_json(200, {"ok": True, "synced": [a["id"] for a in chosen]})
            except Exception as err:
                return self.send_json(500, {"ok": False, "error": str(err)})
        if path != "/api/probes":
            return self.send_json(404, {"ok": False, "error": "Not found"})
        try:
            with LOCK:
                agents, probes = load_json(AGENTS_FILE, []), load_json(PROBES_FILE, [])
                probe = validate_probe(body, agents)
                probes = [p for p in probes if p["key"] != probe["key"]] + [probe]
                agent = next(a for a in agents if a["id"] == probe["agent"])
                sync_agent(agent, probes, check_key=probe["key"])
                save_json(PROBES_FILE, probes)
            self.send_json(200, {"ok": True, "probe": probe})
        except ValueError as err:
            self.send_json(400, {"ok": False, "error": str(err)})
        except Exception as err:
            self.send_json(500, {"ok": False, "error": str(err)})

    def do_DELETE(self):
        path = urlparse(self.path).path
        if not path.startswith("/api/probes/"):
            return self.send_json(404, {"ok": False, "error": "Not found"})
        if not self.check_auth():
            return
        if path == "/api/probes/topology":
            with LOCK:
                if TOPO_FILE.exists():
                    TOPO_FILE.unlink()
            return self.send_json(200, {"ok": True, "reset": True})
        key = unquote(path[len("/api/probes/"):]).strip()
        if not KEY_RE.match(key):
            return self.send_json(400, {"ok": False, "error": "Invalid key"})
        try:
            with LOCK:
                agents, probes = load_json(AGENTS_FILE, []), load_json(PROBES_FILE, [])
                old = next((p for p in probes if p["key"] == key), None)
                if not old:
                    return self.send_json(404, {"ok": False, "error": "Probe not found"})
                probes = [p for p in probes if p["key"] != key]
                agent = next((a for a in agents if a["id"] == old["agent"]), None)
                if agent:
                    sync_agent(agent, probes)
                save_json(PROBES_FILE, probes)
            self.send_json(200, {"ok": True, "deleted": key})
        except Exception as err:
            self.send_json(500, {"ok": False, "error": str(err)})


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--sync":
        target = sys.argv[2] if len(sys.argv) >= 3 else None
        agents, probes = load_json(AGENTS_FILE, []), load_json(PROBES_FILE, [])
        for a in agents:
            if not target or a["id"] == target:
                print(f"Syncing {a['id']} ({a.get('name', a['id'])})...")
                sync_agent(a, probes)
        print("Sync done.")
        sys.exit(0)
    print(f"netdata-topo-api listening on http://{LISTEN_HOST}:{LISTEN_PORT}")
    threading.Thread(target=_traffic_bg_loop, daemon=True).start()
    class _Srv(ThreadingHTTPServer):
        request_queue_size = 64
    _Srv((LISTEN_HOST, LISTEN_PORT), Handler).serve_forever()
