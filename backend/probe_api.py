#!/usr/bin/env python3
"""Netdata Topo Ping - Lightweight Probe Manager API (/api/probes).

Zero third-party dependencies (Python 3 stdlib only).
Manages Netdata go.d portcheck.conf & ping.conf safely inside marker blocks.
"""
import hashlib, hmac, http.client, ipaddress, json, os, queue, re, secrets, shlex, socket, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlencode, urlparse

DATA_DIR = Path(os.environ.get("TOPO_DATA_DIR", "/opt/netdata-topo-api/data"))
AGENTS_FILE = DATA_DIR / "agents.json"
PROBES_FILE = DATA_DIR / "probes.json"
TOPO_FILE = DATA_DIR / "topology.json"
TRAFFIC_FILE = DATA_DIR / "traffic_totals.json"
SETTINGS_FILE = DATA_DIR / "settings.json"
ALLOW_PRIVATE_IPS_ENV = os.environ.get("ALLOW_PRIVATE_IPS", "0") == "1"
_DEFAULT_METRICS_PATH = "/run/netdata-topo-api/agent_metrics.json" if Path("/run/netdata-topo-api").is_dir() else str(DATA_DIR / "agent_metrics.json")
AGENT_METRICS_FILE = Path(os.environ.get("AGENT_METRICS_FILE", _DEFAULT_METRICS_PATH))
TRAFFIC_LOCK = threading.Lock()
AGENT_METRICS_LOCK = threading.Lock()
_TRAFFIC_MEM = None
_AGENT_METRICS = {}
_AGENT_TRAFFIC = {}
_AGENT_LINK_TRAFFIC = {}
_AGENT_METRICS_LAST_FLUSH = 0.0
_AGENT_SEEN = {}
_JSON_CACHE = {}
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
LISTEN_HOST = os.environ.get("LISTEN_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "6367"))
NETDATA_URL = os.environ.get("NETDATA_URL", "http://127.0.0.1:19999")
_ND_PARSED = urlparse(NETDATA_URL)
_ND_HOST = _ND_PARSED.hostname or "127.0.0.1"
_ND_PORT = _ND_PARSED.port or (443 if _ND_PARSED.scheme == "https" else 80)
_ND_SCHEME = _ND_PARSED.scheme or "http"
_ND_POOL = queue.LifoQueue(maxsize=4)
SSH_TIMEOUT = int(os.environ.get("SSH_TIMEOUT", "60"))
ALLOWED_PUBLIC_CONTEXTS = {"portcheck.status|portcheck.latency|ping.host_packets", "ping.host_rtt", "tunnel.traffic"}
ALLOWED_ADMIN_CONTEXTS = set()
PORTCHECK_SCRUB_RE = re.compile(r"(portcheck_[^\s,\"@]+?\.port_)\d{1,5}(_(?:status|connection_latency))")
PING_SCRUB_RE = re.compile(r"(ping_[^\s,\"@]+?\.(?:host_packets|host_rtt)_)[^\s,\"@]+")

KEY_RE = re.compile(r"^[a-zA-Z0-9_-]{2,40}$")
HOST_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")
START_MARK = "# --- NETDATA-TOPO-MANAGED-START ---"
END_MARK = "# --- NETDATA-TOPO-MANAGED-END ---"
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
LOCK = threading.Lock()
SYNC_LOCK = threading.Lock()
_AUTH_FAIL_LOCK = threading.Lock()
_AUTH_FAILS = {}
AUTH_FAIL_WINDOW = 60.0
AUTH_FAIL_LIMIT = 10


def load_json(path: Path, default):
    try:
        st = path.stat()
        key = str(path)
        ent = _JSON_CACHE.get(key)
        if ent and ent[0] == (st.st_mtime_ns, st.st_ino, st.st_size):
            return json.loads(ent[1])
        raw = path.read_text(encoding="utf-8")
        _JSON_CACHE[key] = ((st.st_mtime_ns, st.st_ino, st.st_size), raw)
        return json.loads(raw)
    except FileNotFoundError:
        _JSON_CACHE.pop(str(path), None)
        return default


def save_json(path: Path, obj, mode: int = 0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    raw = json.dumps(obj, ensure_ascii=False, indent=2) + "\n"
    tmp.write_text(raw, encoding="utf-8")
    try:
        os.chmod(tmp, mode)
    except OSError:
        pass
    tmp.replace(path)
    _JSON_CACHE.pop(str(path), None)


NAT64_NETS = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))
RFC1918_NETS = (ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"), ipaddress.ip_network("192.168.0.0/16"))
ULA_NET = ipaddress.ip_network("fc00::/7")


def load_settings() -> dict:
    raw = load_json(SETTINGS_FILE, {})
    allow_priv = raw.get("allowPrivateIps") if isinstance(raw, dict) and "allowPrivateIps" in raw else ALLOW_PRIVATE_IPS_ENV
    return {"allowPrivateIps": bool(allow_priv)}


def is_forbidden_ip(ip, allow_private: bool = False) -> bool:
    for attr in ("ipv4_mapped", "sixtofour"):
        sub = getattr(ip, attr, None)
        if sub is not None and is_forbidden_ip(sub, allow_private=allow_private):
            return True
    teredo = getattr(ip, "teredo", None)
    if isinstance(teredo, tuple):
        for sub in teredo:
            if sub is not None and is_forbidden_ip(sub, allow_private=allow_private):
                return True
    # Always block loopback, link-local (incl. 169.254.169.254 cloud metadata), unspecified, multicast, reserved, NAT64
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return True
    if ip.version == 6 and any(ip in net for net in NAT64_NETS):
        return True
    if allow_private:
        if ip.version == 4 and (ip in CGNAT_NET or any(ip in net for net in RFC1918_NETS)):
            return False
        if ip.version == 6 and ip in ULA_NET:
            return False
    if not ip.is_global or ip.is_private:
        return True
    if ip.version == 4 and ip in CGNAT_NET:
        return True
    return False


def validate_host(host: str, allow_private: bool = False) -> str:
    h = (host or "").strip()
    if not h or len(h) > 253 or any(c.isspace() for c in h):
        raise ValueError("Invalid target host")
    try:
        ip = ipaddress.ip_address(h)
        if is_forbidden_ip(ip, allow_private=allow_private):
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
        if is_forbidden_ip(resolved, allow_private=allow_private):
            raise ValueError("Domain resolves to a private or reserved IP")
    return h
_LOCAL_AGENT = {"id": "local", "name": "主控本机", "type": "local", "netdata_dir": "/etc/netdata/go.d"}


def _agents_with_local(agents: list) -> list:
    if any(a.get("id") == "local" for a in agents):
        return agents
    return list(agents) + [_LOCAL_AGENT]


def validate_probe(body: dict, agents: list, allow_private: bool = False) -> dict:
    key = str(body.get("key", "")).strip()
    if not KEY_RE.match(key):
        raise ValueError("key must be 2-40 chars [a-zA-Z0-9_-]")
    agent = str(body.get("agent", "")).strip()
    if agent not in {a["id"] for a in _agents_with_local(agents)}:
        raise ValueError(f"Unknown agent: {agent}")
    mode = str(body.get("mode", "tcp_only")).strip().lower()
    if mode not in ("tcp", "tcp_only", "icmp"):
        raise ValueError("mode must be tcp, tcp_only, or icmp")
    host = validate_host(body.get("host", ""), allow_private=allow_private)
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
    if role not in ("user", "entry", "relay", "relay_exit", "exit"):
        role = "user"
    flag = str(body.get("flag", "CN")).strip().upper()[:8] or "CN"
    return {"key": key, "agent": agent, "mode": mode, "host": host, "port": port, "name": name, "role": role, "flag": flag}


def render_portcheck_block(probes: list, allow_private: bool = False) -> str:
    lines = [START_MARK]
    if allow_private:
        lines.append("# TOPO-ALLOW-PRIVATE: 1")
    for p in probes:
        if p["mode"] not in ("tcp", "tcp_only"):
            continue
        lines += [
            f"  - name: {p['key']}",
            f'    host: "{p["host"]}"',
            f"    ports: [{p['port']}]",
            "    timeout: 2",
            "    update_every: 5",
        ]
    lines.append(END_MARK)
    return "\n".join(lines)


def render_ping_block(probes: list, allow_private: bool = False) -> str:
    lines = [START_MARK]
    if allow_private:
        lines.append("# TOPO-ALLOW-PRIVATE: 1")
    for p in probes:
        if p["mode"] == "tcp_only":
            continue
        lines += [
            f"  - name: {p['key']}",
            "    hosts:",
            f'      - "{p["host"]}"',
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


def _reindent_block(block: str, indent: int) -> str:
    if indent == 2:
        return block
    out = []
    for line in block.splitlines():
        if line in (START_MARK, END_MARK):
            out.append(line)
        elif line.startswith("  "):
            out.append((" " * indent) + line[2:])
        else:
            out.append(line)
    return "\n".join(out)


def merge_yaml(existing: str, block: str) -> str:
    pat = re.compile(re.escape(START_MARK) + r"[\s\S]*?" + re.escape(END_MARK))
    if pat.search(existing):
        # Preserve indentation style of existing unmanaged items if present
        stripped = pat.sub("", existing)
        m_item = re.search(r"(?m)^( *)- ", stripped)
        ind = len(m_item.group(1)) if m_item else 2
        return pat.sub(lambda _: _reindent_block(block, ind), existing).rstrip() + "\n"
    base = existing.rstrip()
    if not base:
        return "jobs:\n" + block + "\n"
    lines = base.splitlines()
    jobs_idx = next((i for i, l in enumerate(lines) if re.match(r"^jobs\s*:", l)), None)
    if jobs_idx is None:
        return base + "\n\njobs:\n" + block + "\n"
    # Replace inline `jobs: []` with block form
    if re.match(r"^jobs\s*:\s*\[\s*\]\s*(?:#.*)?$", lines[jobs_idx]):
        lines[jobs_idx] = "jobs:"
        insert_at = jobs_idx + 1
        return "\n".join(lines[:insert_at] + [block] + lines[insert_at:]).rstrip() + "\n"
    # Find end of jobs: section (stop before next top-level key like `update_every:`) & detect indent
    insert_at = len(lines)
    detected_indent = None
    for i in range(jobs_idx + 1, len(lines)):
        ln = lines[i]
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        if re.match(r"^[A-Za-z0-9_.-]+\s*:", ln):
            insert_at = i
            break
        m_li = re.match(r"^( *)-\s", ln)
        if m_li and detected_indent is None:
            detected_indent = len(m_li.group(1))
    ind = 2 if detected_indent is None else detected_indent
    return "\n".join(lines[:insert_at] + [_reindent_block(block, ind)] + lines[insert_at:]).rstrip() + "\n"


def ssh_cmd(agent: dict) -> list:
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new"]
    if agent.get("ssh_port"):
        cmd += ["-p", str(agent["ssh_port"])]
    if agent.get("ssh_key"):
        cmd += ["-o", "IdentitiesOnly=yes", "-i", str(agent["ssh_key"])]
    cmd += ["--", str(agent["ssh"])]
    return cmd


def sync_agent(agent: dict, all_probes: list, check_key: str = None):
    if agent.get("type") == "agent":
        return
    mine = [p for p in all_probes if p["agent"] == agent["id"]]
    cfg_dir = agent.get("netdata_dir", "/etc/netdata/go.d").rstrip("/")
    allow_priv = load_settings()["allowPrivateIps"]
    files = {
        f"{cfg_dir}/portcheck.conf": render_portcheck_block(mine, allow_private=allow_priv),
        f"{cfg_dir}/ping.conf": render_ping_block(mine, allow_private=allow_priv),
    }
    is_local = agent.get("type", "local") == "local" or not agent.get("ssh")
    base = [] if is_local else ssh_cmd(agent)
    reload_cmd = "pkill -HUP -f '[l]ight-probe-plugin.py' || pkill -x go.d.plugin || systemctl reload-or-restart netdata"
    existing_map = {}
    for path_str in files:
        if is_local:
            fp = Path(path_str)
            existing_map[path_str] = fp.read_text(encoding="utf-8") if fp.exists() else ""
        else:
            r = subprocess.run(base + [f"cat -- {shlex.quote(path_str)}"], capture_output=True, text=True, timeout=SSH_TIMEOUT)
            existing_map[path_str] = r.stdout if r.returncode == 0 else ""
        if check_key and check_key in unmanaged_job_names(existing_map[path_str]):
            raise ValueError(f"Key '{check_key}' conflicts with an existing manual Netdata job")
    if is_local:
        Path(cfg_dir).mkdir(parents=True, exist_ok=True)
        for path_str, block in files.items():
            fp = Path(path_str)
            if fp.exists():
                Path(path_str + ".bak").write_text(existing_map[path_str], encoding="utf-8")
            tmp = Path(path_str + ".tmp")
            tmp.write_text(merge_yaml(existing_map[path_str], block), encoding="utf-8")
            tmp.replace(fp)
        rl = subprocess.run(["sh", "-c", reload_cmd], capture_output=True, text=True, check=False, timeout=30)
        if rl.returncode != 0:
            sys.stderr.write(f"[netdata-topo-api] local reload warn ({agent['id']}): rc={rl.returncode} {rl.stderr.strip()}\n")
        return
    q_dir = shlex.quote(cfg_dir)
    for path_str, block in files.items():
        merged = merge_yaml(existing_map[path_str], block)
        q_p, q_tmp, q_bak = shlex.quote(path_str), shlex.quote(path_str + ".tmp"), shlex.quote(path_str + ".bak")
        remote_write = f"mkdir -p {q_dir} && ([ -f {q_p} ] && cp -p {q_p} {q_bak} || true) && cat > {q_tmp} && mv -f {q_tmp} {q_p}"
        w = subprocess.run(base + [remote_write], input=merged, text=True, capture_output=True, timeout=SSH_TIMEOUT)
        if w.returncode != 0:
            raise RuntimeError(f"SSH write failed ({agent['id']}:{path_str}): {w.stderr.strip()}")
    rl = subprocess.run(base + [reload_cmd], capture_output=True, text=True, check=False, timeout=SSH_TIMEOUT)
    if rl.returncode != 0:
        sys.stderr.write(f"[netdata-topo-api] remote reload warn ({agent['id']}): rc={rl.returncode} {rl.stderr.strip()}\n")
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
    for k, v in list(data.items()):
        if k == "data":
            continue
        if k == "summary" and isinstance(v, dict):
            v["labels"] = []
            if isinstance(v.get("nodes"), list):
                v["nodes"] = [{nk: n[nk] for nk in ("mg", "nm", "ni", "nd") if nk in n} for n in v["nodes"] if isinstance(n, dict)]
            for sk in list(v.keys()):
                if sk not in ("labels", "nodes"):
                    v[sk] = scrub_obj(v[sk])
        elif k == "result" and isinstance(v, dict):
            for rk in list(v.keys()):
                if rk != "data":
                    v[rk] = scrub_obj(v[rk])
        else:
            data[k] = scrub_obj(v)
    return data


def fetch_netdata_raw(query_str: str, timeout: int = 20) -> bytes:
    """Fetch Netdata /api/v3/data over a process-wide persistent HTTP keep-alive pool."""
    path = f"/api/v3/data?{query_str}"
    conn_cls = http.client.HTTPSConnection if _ND_SCHEME == "https" else http.client.HTTPConnection
    for attempt in range(2):
        conn = None
        if attempt == 0:
            now_m = time.monotonic()
            while True:
                try:
                    cand, ts_m = _ND_POOL.get_nowait()
                except queue.Empty:
                    break
                if now_m - ts_m < 45.0:
                    conn = cand
                    break
                try:
                    cand.close()
                except Exception:
                    pass
        if conn is None:
            conn = conn_cls(_ND_HOST, _ND_PORT, timeout=timeout)
        else:
            conn.timeout = timeout
        try:
            conn.request("GET", path, headers={"Connection": "keep-alive"})
            resp = conn.getresponse()
            body = resp.read()
            if resp.status != 200:
                raise RuntimeError(f"Netdata HTTP {resp.status}")
            try:
                _ND_POOL.put_nowait((conn, time.monotonic()))
            except queue.Full:
                conn.close()
            return body
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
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


_SENSITIVE_TEXT_RE = re.compile(r"(\b\d{1,3}\.\d{1,3}\.(?:\d{1,3}\.\d{1,3}|\*)|[0-9a-fA-F]{0,4}:[0-9a-fA-F]{0,4}:[0-9a-fA-F:]*|\b[a-zA-Z0-9-]+\.(?:com|net|org|io|xyz|top|cc|cn|hk|tw|jp|sg|us|uk|de|me|dev|app|cloud|site|online|shop|vip|icu|win|info|biz|co|gg|tv|ai|pro|tech|fun|live|link|ltd|work|club|pub|run|cyou|cfd|sbs|pw|tk|ml|ga|cf|gq|ru|su|nl|fr|ca|au|kr|in|br|eu)\b|\*)", re.IGNORECASE)
_NODE_KEYS = ("id", "name", "flag", "role", "subtitle", "x", "y", "trafficHost", "intraProbeKey", "intraMs")
_EDGE_KEYS = ("id", "from", "to", "probeKey", "ipMask", "trafficKey", "trafficHost", "warnMs", "badMs", "staticMs")
_SETTING_KEYS = ("autoDiscover", "autoHideRemoved", "showList", "edgeStyle", "showRouteTag", "pageLayout", "siteTitle", "siteSubtitle", "siteLogo")
_SITE_LOGO_RE = re.compile(r"^data:image/(?:png|jpeg|webp);base64,[A-Za-z0-9+/=]{16,40000}$")
_PAGE_BLOCK_IDS = ("telemetry", "status", "filter", "workspace", "list", "footer")
_KPI_KEYS = ("online", "inRate", "outRate", "anomalies", "totalTraffic")
_WS_KEYS = ("routeRail", "topoLegend", "topoHint")


def _sanitize_page_layout(raw):
    if not isinstance(raw, dict):
        return None
    seen, order = set(), []
    if isinstance(raw.get("order"), list):
        for x in raw["order"]:
            if isinstance(x, str) and x in _PAGE_BLOCK_IDS and x not in seen:
                seen.add(x)
                order.append(x)
    for x in _PAGE_BLOCK_IDS:
        if x not in seen:
            order.append(x)
    hidden = []
    if isinstance(raw.get("hidden"), list):
        hseen = set()
        for x in raw["hidden"]:
            if isinstance(x, str) and x in _PAGE_BLOCK_IDS and x not in hseen:
                hseen.add(x)
                hidden.append(x)
    kpi = {}
    if isinstance(raw.get("kpi"), dict):
        for k in _KPI_KEYS:
            if isinstance(raw["kpi"].get(k), bool):
                kpi[k] = raw["kpi"][k]
    ws = {}
    if isinstance(raw.get("workspace"), dict):
        for k in _WS_KEYS:
            if isinstance(raw["workspace"].get(k), bool):
                ws[k] = raw["workspace"][k]
    return {"order": order, "hidden": hidden, "kpi": kpi, "workspace": ws}


def sanitize_public_topology(topo):
    if not isinstance(topo, dict):
        return None
    nodes, edges = [], []
    for n in (topo.get("nodes") or [])[:64]:
        if not isinstance(n, dict) or not isinstance(n.get("id"), str):
            continue
        cn = {k: n[k] for k in _NODE_KEYS if k in n}
        if isinstance(cn.get("name"), str) and _SENSITIVE_TEXT_RE.search(cn["name"]):
            cn["name"] = "已脱敏节点"
        sub = cn.get("subtitle")
        if isinstance(sub, str) and _SENSITIVE_TEXT_RE.search(sub):
            cn["subtitle"] = ""
        if "intraProbeKey" in cn:
            ipk = str(cn.get("intraProbeKey") or "").strip()
            if re.match(r"^[a-zA-Z0-9_.-]{1,64}$", ipk):
                cn["intraProbeKey"] = ipk
            else:
                cn.pop("intraProbeKey", None)
        if "intraMs" in cn:
            try:
                im = float(cn["intraMs"])
                if 0 < im <= 5000:
                    cn["intraMs"] = round(im, 1)
                else:
                    cn.pop("intraMs", None)
            except Exception:
                cn.pop("intraMs", None)
        nodes.append(cn)
    for e in (topo.get("edges") or [])[:128]:
        if not isinstance(e, dict) or not isinstance(e.get("from"), str) or not isinstance(e.get("to"), str):
            continue
        ce = {k: e[k] for k in _EDGE_KEYS if k in e}
        im = ce.get("ipMask")
        if isinstance(im, str) and _SENSITIVE_TEXT_RE.search(im):
            ce["ipMask"] = "已脱敏"
        if "staticMs" in ce:
            try:
                sm = float(ce["staticMs"])
                if 0 < sm <= 5000:
                    ce["staticMs"] = round(sm, 1)
                else:
                    ce.pop("staticMs", None)
            except Exception:
                ce.pop("staticMs", None)
        edges.append(ce)
    settings = topo.get("settings")
    clean_settings = {k: settings[k] for k in _SETTING_KEYS if k in settings} if isinstance(settings, dict) else {}
    if "pageLayout" in clean_settings:
        pl = _sanitize_page_layout(clean_settings.get("pageLayout"))
        if pl is not None:
            clean_settings["pageLayout"] = pl
        else:
            clean_settings.pop("pageLayout", None)
    for sk, max_len in (("siteTitle", 40), ("siteSubtitle", 80)):
        if sk in clean_settings:
            sv = re.sub(r"[\x00-\x1f\x7f]", "", str(clean_settings.get(sk) or "")).strip()[:max_len]
            if sv:
                clean_settings[sk] = sv
            else:
                clean_settings.pop(sk, None)
    if "siteLogo" in clean_settings:
        lv = str(clean_settings.get("siteLogo") or "").strip()
        if _SITE_LOGO_RE.match(lv):
            clean_settings["siteLogo"] = lv
        else:
            clean_settings.pop("siteLogo", None)
    out = {"version": 2, "nodes": nodes, "edges": edges, "settings": clean_settings}
    if isinstance(topo.get("hiddenProbes"), list):
        out["hiddenProbes"] = [str(x)[:64] for x in topo["hiddenProbes"][:128] if isinstance(x, str)]
    return out


def _hash_token(tok: str) -> str:
    return hashlib.sha256(tok.encode("utf-8")).hexdigest()


def _preload_agent_metrics():
    try:
        data = load_json(AGENT_METRICS_FILE, None)
        if isinstance(data, dict):
            with AGENT_METRICS_LOCK:
                if isinstance(data.get("probes"), dict):
                    _AGENT_METRICS.update(data["probes"])
                if isinstance(data.get("traffic"), dict):
                    _AGENT_TRAFFIC.update(data["traffic"])
                if isinstance(data.get("trafficLinks"), dict):
                    _AGENT_LINK_TRAFFIC.update(data["trafficLinks"])
    except Exception:
        pass


def _flush_agent_metrics(force: bool = False):
    global _AGENT_METRICS_LAST_FLUSH
    now = time.monotonic()
    is_tmpfs = str(AGENT_METRICS_FILE).startswith(("/run/", "/dev/shm/"))
    if not force and not is_tmpfs and (now - _AGENT_METRICS_LAST_FLUSH) < 0.8:
        return
    _AGENT_METRICS_LAST_FLUSH = now
    save_json(AGENT_METRICS_FILE, {"updatedTs": time.time(), "probes": _AGENT_METRICS, "traffic": _AGENT_TRAFFIC, "trafficLinks": _AGENT_LINK_TRAFFIC}, mode=0o644)


def public_agents(agents: list) -> list:
    now = time.time()
    out = []
    for a in agents:
        aid = a["id"]
        item = {"id": aid, "name": a.get("name", aid), "type": a.get("type", "local")}
        if a.get("type") == "agent":
            seen = max(float(a.get("lastSeen") or 0), float(_AGENT_SEEN.get(aid) or 0))
            item["online"] = seen > 0 and (now - seen) < 45
            item["lastSeen"] = int(seen) if seen else 0
        for k in ("role", "flag"):
            if a.get(k):
                item[k] = a[k]
        out.append(item)
    return out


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
    db = d.get("db") or {}
    view = d.get("view") or {}
    db_ue = max(1, int(db.get("update_every") or 1))
    for ci, lbl in enumerate(labels):
        if ci == 0 or not isinstance(lbl, str) or "@" not in lbl:
            continue
        dim_inst, mg = lbl.split("@", 1)
        if "," not in dim_inst:
            continue
        dim, inst = dim_inst.split(",", 1)
        if dim not in ("in", "out") or not inst.startswith("tunnel."):
            continue
        tname = inst[7:]
        if tname.startswith("agent_"):
            aid_s = tname[6:]
            key = f"{aid_s}@agent:{aid_s}"
        elif tname.startswith("link_"):
            lk_s = tname[5:]
            key = f"{lk_s}@link:{lk_s}"
        else:
            key = f"{tname}@{nodes.get(mg, mg[:8])}"
        s = 0.0
        for r in rows:
            cell = r[ci] if ci < len(r) else None
            v = cell[0] if isinstance(cell, list) else cell
            if isinstance(v, (int, float)) and v > 0:
                s += v * 125.0 * db_ue
        if s > 0:
            rec = delta.setdefault(key, {"in": 0.0, "out": 0.0})
            rec[dim] += s
    return int(db.get("first_entry") or 0), int(view.get("before") or before_ts), delta


def sync_traffic_totals():
    global _TRAFFIC_MEM
    now_end = int(time.time()) - 5
    with TRAFFIC_LOCK:
        st_snap = _TRAFFIC_MEM if _TRAFFIC_MEM is not None else load_json(TRAFFIC_FILE, None)
        last_ts = int(st_snap.get("lastTs") or 0) if isinstance(st_snap, dict) and isinstance(st_snap.get("byTunnel"), dict) else None
    if last_ts is None:
        fe, _, _ = _query_traffic_sum(now_end - 60, now_end)
        seed_start = fe if fe and fe < now_end else (now_end - 60)
        _, end_ts, delta = _query_traffic_sum(seed_start, now_end)
        is_seed = True
    else:
        if now_end <= last_ts:
            return st_snap
        _, end_ts, delta = _query_traffic_sum(last_ts + 1, now_end)
        seed_start = last_ts
        is_seed = False
    with TRAFFIC_LOCK:
        st = _TRAFFIC_MEM if _TRAFFIC_MEM is not None else load_json(TRAFFIC_FILE, None)
        if is_seed or not isinstance(st, dict) or not isinstance(st.get("byTunnel"), dict):
            st = {"sinceTs": seed_start, "lastTs": end_ts, "byTunnel": {}}
        else:
            if int(st.get("lastTs") or 0) != last_ts:
                return st  # reset occurred concurrently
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
    timeout = 15

    def log_message(self, fmt, *args):
        # Skip noisy 200 logs on high-frequency read endpoints; always log errors & admin ops
        if len(args) >= 2 and str(args[1]) in ("200", "304") and str(args[0]).startswith(("GET /api/v3/data", "GET /api/probes/meta", "GET /api/agent/desired", "POST /api/agent/ingest")):
            return
        sys.stderr.write(f"[netdata-topo-api] {self.address_string()} {fmt % args}\n")

    def send_json(self, code: int, obj: dict, cache_control: str = "no-store"):
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", cache_control)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _client_ip(self) -> str:
        peer = self.client_address[0] if getattr(self, "client_address", None) else "unknown"
        if peer in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            xff = (self.headers.get("X-Real-IP") or "").strip()
            if xff:
                return xff[:64]
        return peer

    def _auth_rate_limited(self, scope: str, ip: str) -> bool:
        bkey = (scope, ip)
        now = time.monotonic()
        with _AUTH_FAIL_LOCK:
            ts_list = [t for t in _AUTH_FAILS.get(bkey, []) if now - t < AUTH_FAIL_WINDOW]
            if len(ts_list) >= AUTH_FAIL_LIMIT:
                _AUTH_FAILS[bkey] = ts_list
                return True
        return False

    def _auth_record_fail(self, scope: str, ip: str):
        bkey = (scope, ip)
        now = time.monotonic()
        with _AUTH_FAIL_LOCK:
            ts_list = [t for t in _AUTH_FAILS.get(bkey, []) if now - t < AUTH_FAIL_WINDOW]
            ts_list.append(now)
            if len(_AUTH_FAILS) >= 256 and bkey not in _AUTH_FAILS:
                for k in [k for k, v in _AUTH_FAILS.items() if not v or now - v[-1] >= AUTH_FAIL_WINDOW]:
                    _AUTH_FAILS.pop(k, None)
                if len(_AUTH_FAILS) >= 256:
                    _AUTH_FAILS.pop(next(iter(_AUTH_FAILS)), None)
            _AUTH_FAILS[bkey] = ts_list

    def _auth_clear_fail(self, scope: str, ip: str):
        with _AUTH_FAIL_LOCK:
            _AUTH_FAILS.pop((scope, ip), None)

    def check_auth(self) -> bool:
        if not ADMIN_TOKEN:
            self.send_json(500, {"ok": False, "error": "ADMIN_TOKEN not configured"})
            return False
        ip = self._client_ip()
        if self._auth_rate_limited("admin", ip):
            self.send_json(429, {"ok": False, "error": "Too many failed auth attempts"})
            return False
        got = (self.headers.get("Authorization") or "").encode("utf-8", "replace")
        exp = f"Bearer {ADMIN_TOKEN}".encode("utf-8")
        if not hmac.compare_digest(got, exp):
            self._auth_record_fail("admin", ip)
            self.send_json(401, {"ok": False, "error": "Unauthorized"})
            return False
        self._auth_clear_fail("admin", ip)
        return True

    def check_agent_auth(self):
        ip = self._client_ip()
        if self._auth_rate_limited("agent", ip):
            self.send_json(429, {"ok": False, "error": "Too many failed auth attempts"})
            return None
        aid = (self.headers.get("X-Agent-Id") or "").strip()
        auth = self.headers.get("Authorization") or ""
        tok = auth[7:].strip() if auth.startswith("Bearer ") else ""
        with LOCK:
            agents = load_json(AGENTS_FILE, [])
        agent = next((a for a in agents if a.get("id") == aid and a.get("type") == "agent" and a.get("token_hash")), None)
        if not agent or not tok or not hmac.compare_digest(_hash_token(tok).encode("utf-8"), str(agent["token_hash"]).encode("utf-8")):
            self._auth_record_fail("agent", ip)
            self.send_json(401, {"ok": False, "error": "Unauthorized agent"})
            return None
        self._auth_clear_fail("agent", ip)
        _AGENT_SEEN[aid] = time.time()
        return agent

    def handle_agent_desired(self):
        agent = self.check_agent_auth()
        if not agent:
            return
        with LOCK:
            probes = load_json(PROBES_FILE, [])
            allow_priv = load_settings()["allowPrivateIps"]
        mine = [{
            "key": p["key"], "mode": p.get("mode", "tcp"), "host": p["host"],
            "port": p.get("port"), "interval": int(p.get("interval", 1)), "packets": int(p.get("packets", 3))
        } for p in probes if p.get("agent") == agent["id"]]
        raw = json.dumps({"ok": True, "agentId": agent["id"], "allowPrivateIps": allow_priv, "probes": mine}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        etag = '"' + hashlib.sha256(raw).hexdigest()[:16] + '"'
        if (self.headers.get("If-None-Match") or "").strip() == etag:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def handle_agent_ingest(self):
        agent = self.check_agent_auth()
        if not agent:
            return
        try:
            raw_len = int(self.headers.get("Content-Length", "0") or "0")
            if raw_len <= 0 or raw_len > 32768:
                return self.send_json(413 if raw_len > 32768 else 400, {"ok": False, "error": "Invalid body length"})
            body = json.loads(self.rfile.read(raw_len).decode("utf-8"))
        except Exception:
            return self.send_json(400, {"ok": False, "error": "Invalid JSON"})
        items = body.get("results") if isinstance(body, dict) else None
        traffic = body.get("traffic") if isinstance(body, dict) else None
        tlinks = body.get("trafficLinks") if isinstance(body, dict) else None
        if items is None and not isinstance(traffic, dict) and not isinstance(tlinks, dict):
            return self.send_json(400, {"ok": False, "error": "results or traffic required"})
        if items is not None and not isinstance(items, list):
            return self.send_json(400, {"ok": False, "error": "results list required"})
        with LOCK:
            owned = {p["key"]: p for p in load_json(PROBES_FILE, []) if p.get("agent") == agent["id"]}
        now_ts = time.time()
        accepted = 0
        def _clamp_ms(v):
            try: f = float(v); return round(max(0.0, min(60000.0, f)), 3)
            except Exception: return None
        def _clamp_kbps(v):
            try: f = float(v); return round(max(0.0, min(10_000_000.0, f)), 2)
            except Exception: return None
        with AGENT_METRICS_LOCK:
            for it in (items or [])[:64]:
                if not isinstance(it, dict): continue
                k = str(it.get("key") or "").strip()
                if k not in owned: continue
                pdef = owned[k]
                prev = _AGENT_METRICS.get(k)
                rec = dict(prev) if isinstance(prev, dict) and prev.get("mode") == pdef.get("mode", "tcp_only") else {}
                rec.update({"key": k, "agent": agent["id"], "mode": pdef.get("mode", "tcp_only"), "interval": int(pdef.get("interval", 1)), "ts": now_ts})
                if rec["mode"] in ("tcp", "tcp_only") and "status" in it:
                    st = it.get("status")
                    rec["status"] = st if st in ("success", "failed", "timeout") else "failed"
                    rec["latencyMs"] = _clamp_ms(it.get("latencyMs"))
                    rec["tcpTs"] = now_ts
                if rec["mode"] in ("tcp", "icmp") and "sent" in it:
                    try: sent = max(0, min(20, int(it.get("sent", 0))))
                    except Exception: sent = 0
                    try: rcv = max(0, min(sent, int(it.get("received", 0))))
                    except Exception: rcv = 0
                    rec["sent"], rec["received"] = sent, rcv
                    rec["minMs"], rec["maxMs"], rec["avgMs"] = _clamp_ms(it.get("minMs")), _clamp_ms(it.get("maxMs")), _clamp_ms(it.get("avgMs"))
                    rec["icmpTs"] = now_ts
                _AGENT_METRICS[k] = rec
                accepted += 1
            if isinstance(traffic, dict):
                in_k, out_k = _clamp_kbps(traffic.get("inKbps")), _clamp_kbps(traffic.get("outKbps"))
                if in_k is not None and out_k is not None:
                    _AGENT_TRAFFIC[agent["id"]] = {"agent": agent["id"], "inKbps": in_k, "outKbps": out_k, "ts": now_ts}
            if isinstance(tlinks, dict):
                for lk, lv in list(tlinks.items())[:32]:
                    lks = str(lk).strip()
                    if lks in owned and isinstance(lv, dict):
                        in_k, out_k = _clamp_kbps(lv.get("inKbps")), _clamp_kbps(lv.get("outKbps"))
                        if in_k is not None and out_k is not None:
                            _AGENT_LINK_TRAFFIC[lks] = {"key": lks, "agent": agent["id"], "inKbps": in_k, "outKbps": out_k, "ts": now_ts}
            for dead_k in [dk for dk, dv in _AGENT_METRICS.items() if dv.get("agent") == agent["id"] and dk not in owned]:
                _AGENT_METRICS.pop(dead_k, None)
            for dead_lk in [dk for dk, dv in _AGENT_LINK_TRAFFIC.items() if dv.get("agent") == agent["id"] and dk not in owned]:
                _AGENT_LINK_TRAFFIC.pop(dead_lk, None)
            _flush_agent_metrics()
        self.send_json(200, {"ok": True, "accepted": accepted})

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
        if after == -86400 and contexts == "tunnel.traffic" and points in {3, 144, 288}:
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
        if options not in {"minify", "unaligned|minify"}:
            options = "minify"
        fmt = (qs.get("format") or [""])[0].strip().lower()
        if fmt not in {"", "json2"}:
            return self.send_json(403, {"ok": False, "error": "Format not allowed"})
        clean_params = {
            "contexts": contexts, "after": str(after), "points": str(points),
            "group_by": group_by, "time_group": time_group, "tier": tier,
            "options": options
        }
        if fmt == "json2":
            clean_params["format"] = "json2"
        try:
            raw_upstream = fetch_netdata_raw(urlencode(clean_params), timeout=20)
            raw = scrub_netdata_fast_bytes(raw_upstream) if contexts in ALLOWED_PUBLIC_CONTEXTS else raw_upstream
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            if contexts in ALLOWED_ADMIN_CONTEXTS:
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Accel-Expires", "0")
            else:
                ttl = 120 if after <= -21600 else (30 if after <= -1800 else (5 if after <= -300 else 2))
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
        if path == "/api/agent/desired":
            return self.handle_agent_desired()
        if path == "/api/probes/meta":
            with LOCK:
                agents, probes = load_json(AGENTS_FILE, []), load_json(PROBES_FILE, [])
                topology = sanitize_public_topology(load_json(TOPO_FILE, None))
            return self.send_json(200, {
                "ok": True, "agents": public_agents(agents), "probes": public_meta_probes(probes),
                "topology": topology, "trafficTotals": get_traffic_totals_public()
            }, cache_control="public, max-age=2")
        if path != "/api/probes":
            return self.send_json(404, {"ok": False, "error": "Not found"})
        if not self.check_auth():
            return
        with LOCK:
            agents, probes = load_json(AGENTS_FILE, []), load_json(PROBES_FILE, [])
            settings = load_settings()
        self.send_json(200, {"ok": True, "agents": public_agents(agents), "probes": probes, "settings": settings})

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/agent/ingest":
            return self.handle_agent_ingest()
        if not self.check_auth():
            return
        try:
            raw_len = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            return self.send_json(400, {"ok": False, "error": "Invalid Content-Length"})
        if raw_len < 0 or raw_len > 131072:
            return self.send_json(413 if raw_len > 131072 else 400, {"ok": False, "error": "Invalid body length"})
        try:
            body = json.loads(self.rfile.read(raw_len).decode("utf-8") or "{}") if raw_len else {}
        except Exception:
            return self.send_json(400, {"ok": False, "error": "Invalid JSON body"})
        if not isinstance(body, dict):
            return self.send_json(400, {"ok": False, "error": "JSON object expected"})
        if path == "/api/probes/agents":
            name = str(body.get("name") or "").strip()[:40]
            if not name:
                return self.send_json(400, {"ok": False, "error": "Agent name required"})
            role = body.get("role", "entry")
            if role not in ("user", "entry", "relay", "relay_exit", "exit"):
                role = "entry"
            flag = str(body.get("flag", "CN")).strip().upper()
            if flag not in ("CN", "HK", "TW", "SG", "JP", "KR", "US", "DE", "GB", "OTHER"):
                flag = "OTHER"
            req_id = str(body.get("id") or "").strip()
            aid = req_id if (req_id and KEY_RE.match(req_id)) else ("ag-" + secrets.token_hex(3))
            raw_tok = secrets.token_urlsafe(24)
            entry = {"id": aid, "name": name, "type": "agent", "role": role, "flag": flag, "token_hash": _hash_token(raw_tok), "createdTs": int(time.time()), "lastSeen": 0}
            with LOCK:
                agents = load_json(AGENTS_FILE, [])
                if any(a.get("id") == aid for a in agents):
                    return self.send_json(409, {"ok": False, "error": "Agent ID already exists"})
                if len(agents) >= 64:
                    return self.send_json(400, {"ok": False, "error": "Too many agents"})
                agents.append(entry)
                save_json(AGENTS_FILE, agents)
            return self.send_json(200, {"ok": True, "agent": public_agents([entry])[0], "agentToken": raw_tok})
        if path.startswith("/api/probes/agents/"):
            aid = unquote(path[len("/api/probes/agents/"):]).strip()
            if not KEY_RE.match(aid):
                return self.send_json(400, {"ok": False, "error": "Invalid agent id"})
            name = str(body.get("name") or "").strip()[:40]
            if not name:
                return self.send_json(400, {"ok": False, "error": "Agent name required"})
            role = str(body.get("role") or "").strip().lower()
            flag = str(body.get("flag") or "").strip().upper()
            with LOCK:
                agents = load_json(AGENTS_FILE, [])
                target = next((a for a in agents if a.get("id") == aid), None)
                if not target:
                    return self.send_json(404, {"ok": False, "error": "Agent not found"})
                target["name"] = name
                if role in ("user", "entry", "relay", "relay_exit", "exit"):
                    target["role"] = role
                if flag in ("CN", "HK", "TW", "SG", "JP", "KR", "US", "DE", "GB", "OTHER"):
                    target["flag"] = flag
                save_json(AGENTS_FILE, agents)
            return self.send_json(200, {"ok": True, "agent": public_agents([target])[0]})
        if path == "/api/probes/settings":
            allow_priv = bool(body.get("allowPrivateIps"))
            new_st = {"allowPrivateIps": allow_priv}
            with SYNC_LOCK:
                with LOCK:
                    save_json(SETTINGS_FILE, new_st)
                    agents, probes = load_json(AGENTS_FILE, []), load_json(PROBES_FILE, [])
                for a in agents:
                    if a.get("type", "local") != "agent":
                        try:
                            sync_agent(a, probes)
                        except Exception as err:
                            sys.stderr.write(f"[netdata-topo-api] settings sync warn ({a.get('id')}): {err}\n")
            return self.send_json(200, {"ok": True, "settings": new_st})
        if path == "/api/probes/traffic/reset":
            global _TRAFFIC_MEM
            now_ts = int(time.time())
            with TRAFFIC_LOCK:
                _TRAFFIC_MEM = {"sinceTs": now_ts, "lastTs": now_ts, "updatedTs": now_ts, "byTunnel": {}, "byHost": {}}
                save_json(TRAFFIC_FILE, _TRAFFIC_MEM)
            return self.send_json(200, {"ok": True, "reset": True, "sinceTs": now_ts})
        if path == "/api/probes/topology":
            if not isinstance(body.get("nodes"), list) or not isinstance(body.get("edges"), list):
                return self.send_json(400, {"ok": False, "error": "Invalid topology"})
            if len(body["nodes"]) > 64 or len(body["edges"]) > 128:
                return self.send_json(400, {"ok": False, "error": "Too many nodes or edges"})
            clean = sanitize_public_topology(body)
            with LOCK:
                save_json(TOPO_FILE, clean)
            return self.send_json(200, {"ok": True, "saved": True})
        if path == "/api/probes/sync":
            target = body.get("agent")
            try:
                with SYNC_LOCK:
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
                agents_snap = load_json(AGENTS_FILE, [])
                allow_priv = load_settings()["allowPrivateIps"]
            probe = validate_probe(body, agents_snap, allow_private=allow_priv)
            with SYNC_LOCK:
                with LOCK:
                    agents, probes = load_json(AGENTS_FILE, []), load_json(PROBES_FILE, [])
                old_probe = next((p for p in probes if p["key"] == probe["key"]), None)
                new_probes = [p for p in probes if p["key"] != probe["key"]] + [probe]
                all_ag = _agents_with_local(agents)
                agent = next(a for a in all_ag if a["id"] == probe["agent"])
                sync_agent(agent, new_probes, check_key=probe["key"])
                if old_probe and old_probe.get("agent") != probe["agent"]:
                    old_agent = next((a for a in all_ag if a["id"] == old_probe["agent"]), None)
                    if old_agent:
                        sync_agent(old_agent, new_probes)
                        if old_agent.get("type") == "agent":
                            with AGENT_METRICS_LOCK:
                                if _AGENT_METRICS.pop(probe["key"], None) is not None:
                                    _flush_agent_metrics(force=True)
                elif old_probe and agent.get("type") == "agent" and (
                    old_probe.get("mode") != probe["mode"]
                    or old_probe.get("host") != probe["host"]
                    or old_probe.get("port") != probe["port"]
                ):
                    with AGENT_METRICS_LOCK:
                        if _AGENT_METRICS.pop(probe["key"], None) is not None:
                            _flush_agent_metrics(force=True)
                with LOCK:
                    save_json(PROBES_FILE, new_probes)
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
        if path.startswith("/api/probes/agents/"):
            aid = unquote(path[len("/api/probes/agents/"):]).strip()
            if not KEY_RE.match(aid):
                return self.send_json(400, {"ok": False, "error": "Invalid agent id"})
            with SYNC_LOCK:
                with LOCK:
                    agents, probes = load_json(AGENTS_FILE, []), load_json(PROBES_FILE, [])
                    target_a = next((a for a in agents if a.get("id") == aid), None)
                    if not target_a:
                        return self.send_json(404, {"ok": False, "error": "Agent not found"})
                    if target_a.get("type") != "agent":
                        return self.send_json(400, {"ok": False, "error": "Only pull agents can be deleted via API"})
                    new_agents = [a for a in agents if a.get("id") != aid]
                    removed_keys = {p["key"] for p in probes if p.get("agent") == aid}
                    new_probes = [p for p in probes if p.get("agent") != aid]
                    save_json(AGENTS_FILE, new_agents)
                    save_json(PROBES_FILE, new_probes)
                _AGENT_SEEN.pop(aid, None)
                with AGENT_METRICS_LOCK:
                    for rk in removed_keys:
                        _AGENT_METRICS.pop(rk, None)
                        _AGENT_LINK_TRAFFIC.pop(rk, None)
                    _AGENT_TRAFFIC.pop(aid, None)
                    _flush_agent_metrics(force=True)
            return self.send_json(200, {"ok": True, "deletedAgent": aid, "removedProbes": sorted(removed_keys)})
        if path == "/api/probes/topology":
            with LOCK:
                if TOPO_FILE.exists():
                    TOPO_FILE.unlink()
            return self.send_json(200, {"ok": True, "reset": True})
        key = unquote(path[len("/api/probes/"):]).strip()
        if not KEY_RE.match(key):
            return self.send_json(400, {"ok": False, "error": "Invalid key"})
        try:
            with SYNC_LOCK:
                with LOCK:
                    agents, probes = load_json(AGENTS_FILE, []), load_json(PROBES_FILE, [])
                old = next((p for p in probes if p["key"] == key), None)
                if not old:
                    return self.send_json(404, {"ok": False, "error": "Probe not found"})
                new_probes = [p for p in probes if p["key"] != key]
                agent = next((a for a in _agents_with_local(agents) if a["id"] == old["agent"]), None)
                if agent:
                    sync_agent(agent, new_probes)
                with LOCK:
                    save_json(PROBES_FILE, new_probes)
                if agent and agent.get("type") == "agent":
                    with AGENT_METRICS_LOCK:
                        if _AGENT_METRICS.pop(key, None) is not None:
                            _flush_agent_metrics(force=True)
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
    _preload_agent_metrics()
    print(f"netdata-topo-api listening on http://{LISTEN_HOST}:{LISTEN_PORT}")
    threading.Thread(target=_traffic_bg_loop, daemon=True).start()
    _CONN_SEM = threading.BoundedSemaphore(32)
    class _Srv(ThreadingHTTPServer):
        request_queue_size = 64
        daemon_threads = True
        def process_request(self, request, client_address):
            if not _CONN_SEM.acquire(timeout=1):
                self.shutdown_request(request)
                return
            try:
                super().process_request(request, client_address)
            except Exception:
                _CONN_SEM.release()
                self.shutdown_request(request)
        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                _CONN_SEM.release()
    _Srv((LISTEN_HOST, LISTEN_PORT), Handler).serve_forever()
