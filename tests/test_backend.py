import ipaddress
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))
import probe_api  # noqa: E402


class TestProbeApiSecurityAndCorrectness(unittest.TestCase):
    def test_ssrf_blocks_ipv4_mapped_cgnat(self):
        self.assertTrue(probe_api.is_forbidden_ip(ipaddress.ip_address("::ffff:100.64.0.1")))
        self.assertTrue(probe_api.is_forbidden_ip(ipaddress.ip_address("::ffff:127.0.0.1")))
        self.assertTrue(probe_api.is_forbidden_ip(ipaddress.ip_address("100.64.1.2")))
        self.assertFalse(probe_api.is_forbidden_ip(ipaddress.ip_address("1.1.1.1")))

    def test_scrub_regex_dotted_job_and_ipv6(self):
        s1 = "success,portcheck_hk1.relay.port_54321_status@node1"
        self.assertEqual(probe_api.scrub_netdata_str(s1), "success,portcheck_hk1.relay.port_0_status@node1")
        s2 = "avg,ping_hk1.relay.host_rtt_2400:3200::1@node1"
        self.assertEqual(probe_api.scrub_netdata_str(s2), "avg,ping_hk1.relay.host_rtt_target@node1")
        s3 = "sent,ping_hk1.relay.host_packets_203_0_113_99@node1"
        self.assertEqual(probe_api.scrub_netdata_str(s3), "sent,ping_hk1.relay.host_packets_target@node1")

    def test_sanitize_public_topology_blocks_ipv6_domains_and_unknown_fields(self):
        topo = {
            "nodes": [{"id": "n1", "name": "HK", "subtitle": "落地 · 2001:db8:abcd::99", "secret": "leak"}],
            "edges": [
                {"id": "e1", "from": "n1", "to": "n2", "ipMask": "2001:db8::1", "warnMs": 15, "badMs": 30, "staticMs": 32.56, "host": "secret.example.com"},
                {"id": "e2", "from": "n1", "to": "n2", "staticMs": -5},
            ],
        }
        clean = probe_api.sanitize_public_topology(topo)
        self.assertEqual(clean["nodes"][0]["subtitle"], "")
        self.assertNotIn("secret", clean["nodes"][0])
        self.assertEqual(clean["edges"][0]["ipMask"], "已脱敏")
        self.assertEqual(clean["edges"][0]["warnMs"], 15)
        self.assertEqual(clean["edges"][0]["staticMs"], 32.6)
        self.assertNotIn("staticMs", clean["edges"][1])
        self.assertNotIn("host", clean["edges"][0])

    def test_fast_scrub_exact_match(self):
        sample = {
            "summary": {"labels": [{"id": "x", "vl": "secret"}], "instances": ["portcheck_a.b.port_9999_status"]},
            "result": {"labels": ["time", "ping_x.y.host_rtt_2001:db8::1@n1"], "data": [[1700000001, [12.3, 0, 0]]]},
        }
        raw = json.dumps(sample, separators=(",", ":")).encode("utf-8")
        fast = json.loads(probe_api.scrub_netdata_fast_bytes(raw))
        slow = probe_api.scrub_netdata_payload(json.loads(raw))
        self.assertEqual(fast, slow)
        self.assertNotIn("9999", json.dumps(fast))
        self.assertNotIn("2001:db8", json.dumps(fast))

    def test_merge_yaml_handles_empty_list_zero_indent_and_trailing_keys(self):
        blk = probe_api.render_portcheck_block([{"key": "u1", "mode": "tcp_only", "host": "2001:db8::1", "port": 443}])
        # Case 1: inline jobs: []
        m1 = probe_api.merge_yaml("jobs: []\n", blk)
        self.assertIn("jobs:\n# --- NETDATA-TOPO-MANAGED-START ---", m1)
        self.assertIn('host: "2001:db8::1"', m1)
        # Case 2: 0-indented list + trailing top-level key
        existing = "jobs:\n- name: manual\n  host: 1.1.1.1\nupdate_every: 5\n"
        m2 = probe_api.merge_yaml(existing, blk)
        self.assertLess(m2.index("- name: u1"), m2.index("update_every: 5"))
        self.assertIn("\n- name: u1\n", m2)

    def test_ssrf_blocks_6to4_teredo_nat64(self):
        for bad in ("64:ff9b::127.0.0.1", "2002:7f00:1::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2"):
            self.assertTrue(probe_api.is_forbidden_ip(ipaddress.ip_address(bad)), f"Should block {bad}")

    def test_v1_top_level_labels_fallback_scrubbed(self):
        v1_like = {
            "labels": ["time", "portcheck_edge1.port_54321_connection_latency", "ping_edge1.host_rtt_2001:db8::9"],
            "dimension_names": ["portcheck_edge1.port_54321_status"],
            "data": [[1700000001, 12.3, 4.5]],
        }
        cleaned = probe_api.scrub_netdata_payload(v1_like)
        dumped = json.dumps(cleaned)
        self.assertNotIn("54321", dumped)
        self.assertNotIn("2001:db8::9", dumped)
        self.assertEqual(cleaned["data"], [[1700000001, 12.3, 4.5]])

    def test_topology_keeps_benign_versions_and_scrubs_node_name_ip(self):
        topo = {
            "nodes": [
                {"id": "n1", "name": "HK Relay", "subtitle": "1.5Gbps v2.0"},
                {"id": "n2", "name": "198.51.100.9", "subtitle": "EXIT.EXAMPLE.COM"},
            ],
            "edges": [],
        }
        clean = probe_api.sanitize_public_topology(topo)
        self.assertEqual(clean["nodes"][0]["subtitle"], "1.5Gbps v2.0")
        self.assertEqual(clean["nodes"][1]["name"], "已脱敏节点")
        self.assertEqual(clean["nodes"][1]["subtitle"], "")

    def test_light_probe_plugin_parser_and_default_private_block(self):
        import importlib.util, tempfile
        spec = importlib.util.spec_from_file_location("light_probe_plugin", ROOT / "deploy" / "netdata" / "light-probe-plugin.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertTrue(mod.BLOCK_PRIVATE)
        self.assertTrue(mod._is_blocked_ip("169.254.169.254"))
        self.assertTrue(mod._is_blocked_ip("::ffff:100.64.0.1"))
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False, encoding="utf-8") as tf:
            tf.write("jobs:\n  - host: 1.1.1.1\n    name: 'hk-1; bad'\n    update_every: 2\n    ports:\n      - 443\n      - 99999\n      - 8443\nupdate_every: 99\n")
            tpath = tf.name
        try:
            jobs = mod.parse_simple_yaml_jobs(tpath)
            self.assertEqual(len(jobs), 1)
            self.assertEqual(jobs[0]["name"], "hk-1_bad")
            self.assertEqual(jobs[0]["ports"], [443, 8443])
            self.assertEqual(jobs[0]["update_every"], 2)
        finally:
            Path(tpath).unlink(missing_ok=True)
        # Verify obsolete sits in 10th options slot (not 12th module slot)
        emitted = {"portcheck_a.port_443_status": "CHART portcheck_a.port_443_status '' 'TCP' 'boolean' 'status' 'portcheck.status' line 70000 1"}
        captured = []
        orig_w = mod._write_lines
        mod._write_lines = lambda lines: (captured.extend(lines), True)[1]
        try:
            mod.emit_charts([], [], emitted)
        finally:
            mod._write_lines = orig_w
        self.assertTrue(any(l.endswith(" 1 'obsolete'") for l in captured), f"Unexpected obsolete line: {captured}")

        # Verify update_every change triggers CHART re-emit
        emitted2, cap2 = {}, []
        orig_w = mod._write_lines
        mod._write_lines = lambda lines: (cap2.extend(lines), True)[1]
        try:
            mod.emit_charts([{"name": "t1", "ports": [443], "update_every": 1}], [], emitted2)
            cap2.clear()
            mod.emit_charts([{"name": "t1", "ports": [443], "update_every": 15}], [], emitted2)
        finally:
            mod._write_lines = orig_w
        self.assertTrue(any(l.startswith("CHART portcheck_t1.port_443_status ") and l.endswith(" 15") for l in cap2))
        # Verify BrokenPipeError stops plugin loop
        mod.running = True
        orig_stdout = sys.stdout
        class _BrokenOut:
            def write(self, _s): raise BrokenPipeError()
            def flush(self): pass
        sys.stdout = _BrokenOut()
        try:
            self.assertFalse(mod._write_lines(["TEST"]))
            self.assertFalse(mod.running)
        finally:
            sys.stdout = orig_stdout
            mod.running = True
        # Verify stale DNS cache expires past DNS_STALE_MAX
        mod._dns_cache["expired.invalid"] = (2, "1.1.1.1", mod.time.monotonic() - mod.DNS_STALE_MAX - 10)
        self.assertEqual(mod.resolve_target("expired.invalid"), (None, None))
        self.assertNotIn("expired.invalid", mod._dns_cache)

    def test_ssh_cmd_has_double_dash_separator_and_identities_only(self):
        cmd = probe_api.ssh_cmd({"ssh": "user@198.51.100.1", "ssh_port": 2222, "ssh_key": "/root/.ssh/id_ed25519"})
        self.assertEqual(cmd[-2:], ["--", "user@198.51.100.1"])
        self.assertIn("IdentitiesOnly=yes", cmd)

    def test_check_auth_rate_limits_repeated_failures(self):
        orig_tok = probe_api.ADMIN_TOKEN
        probe_api.ADMIN_TOKEN = "secret-test-token"
        probe_api._AUTH_FAILS.clear()
        codes = []
        class _FakeHandler:
            headers = {"X-Real-IP": "198.51.100.99", "Authorization": "Bearer wrong"}
            client_address = ("127.0.0.1", 12345)
            _client_ip = probe_api.Handler._client_ip
            _auth_rate_limited = probe_api.Handler._auth_rate_limited
            _auth_record_fail = probe_api.Handler._auth_record_fail
            _auth_clear_fail = probe_api.Handler._auth_clear_fail
            check_auth = probe_api.Handler.check_auth
            def send_json(self, code, _obj, **_kw):
                codes.append(code)
        try:
            h = _FakeHandler()
            for _ in range(probe_api.AUTH_FAIL_LIMIT + 2):
                self.assertFalse(h.check_auth())
            self.assertEqual(codes[:probe_api.AUTH_FAIL_LIMIT], [401] * probe_api.AUTH_FAIL_LIMIT)
            self.assertEqual(codes[probe_api.AUTH_FAIL_LIMIT:], [429, 429])
            # Clearing agent bucket must NOT clear admin lockout bucket
            h._auth_clear_fail("agent", "198.51.100.99")
            self.assertTrue(h._auth_rate_limited("admin", "198.51.100.99"))
            # Non-loopback peer must NOT trust spoofed X-Real-IP
            h.client_address = ("203.0.113.5", 54321)
            self.assertEqual(h._client_ip(), "203.0.113.5")
        finally:
            probe_api.ADMIN_TOKEN = orig_tok
            probe_api._AUTH_FAILS.clear()

    def test_pull_agent_ingest_isolation_and_plugin_emit(self):
        import importlib.util
        # Verify agent-ingest-plugin emits once per fresh ts (no multi-emit or fake-alive) & marks obsolete cleanly
        spec = importlib.util.spec_from_file_location("agent_ingest", ROOT / "deploy" / "netdata" / "agent-ingest-plugin.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        emitted, captured, last_ts = {}, [], {}
        orig_w = mod.write_lines
        mod.write_lines = lambda lines: (captured.extend(lines), True)[1]
        try:
            now = mod.time.time()
            sample = {"ag1-hk": {"mode": "tcp", "interval": 5, "ts": now, "status": "success", "latencyMs": 12.5, "sent": 3, "received": 3, "minMs": 10.0, "maxMs": 14.0, "avgMs": 12.0}}
            mod.emit_tick(sample, emitted, now, last_ts)
            self.assertTrue(any("BEGIN portcheck_ag1-hk.port_0_status" in l for l in captured))
            self.assertTrue(any("BEGIN ping_ag1-hk.host_rtt_target" in l for l in captured))
            # Second tick with SAME ts must NOT re-emit BEGIN/SET (prevents 5x count amplification & fake-alive)
            captured.clear()
            mod.emit_tick(sample, emitted, now + 1.0, last_ts)
            self.assertFalse(any(l.startswith("BEGIN ") for l in captured), f"Duplicate emit on stale ts: {captured}")
            # Third tick where only icmpTs updates must emit ping_* ONLY, NOT re-emit portcheck_*
            captured.clear()
            sample["ag1-hk"]["tcpTs"] = now
            sample["ag1-hk"]["icmpTs"] = now + 2.0
            sample["ag1-hk"]["ts"] = now + 2.0
            mod.emit_tick(sample, emitted, now + 2.0, last_ts)
            self.assertTrue(any("BEGIN ping_ag1-hk.host_packets_target" in l for l in captured))
            self.assertFalse(any("BEGIN portcheck_ag1-hk." in l for l in captured), f"Unexpected TCP re-emit: {captured}")
            # Verify optional agent traffic and per-link traffic emit isolated charts
            captured.clear()
            mod.emit_tick(
                sample, emitted, now + 2.5, last_ts,
                {"softrouter": {"inKbps": 1234.5, "outKbps": 456.7, "ts": now + 2.5}},
                {"sr-gz": {"inKbps": 88.8, "outKbps": 222.2, "ts": now + 2.5}},
            )
            self.assertTrue(any("CHART tunnel.agent_softrouter " in l for l in captured))
            self.assertTrue(any("SET in = 1234500" in l for l in captured))
            self.assertTrue(any("CHART tunnel.link_sr-gz " in l for l in captured))
            self.assertTrue(any("SET out = 222200" in l for l in captured))
            # Traffic rate holds continuously within TRAFFIC_HOLD_SEC (prevents Netdata None gaps when PUSH_SEC > UPDATE_EVERY)
            captured.clear()
            mod.emit_tick(
                sample, emitted, now + 8.5, last_ts,
                {"softrouter": {"inKbps": 1234.5, "outKbps": 456.7, "ts": now + 2.5}},
                {"sr-gz": {"inKbps": 88.8, "outKbps": 222.2, "ts": now + 2.5}},
            )
            self.assertTrue(any("BEGIN tunnel.agent_softrouter" in l for l in captured))
            self.assertTrue(any("BEGIN tunnel.link_sr-gz" in l for l in captured))
            # Once past TRAFFIC_HOLD_SEC, stale traffic stops emitting (never fake-alive)
            captured.clear()
            mod.emit_tick(
                sample, emitted, now + 35.0, last_ts,
                {"softrouter": {"inKbps": 1234.5, "outKbps": 456.7, "ts": now + 2.5}},
                {"sr-gz": {"inKbps": 88.8, "outKbps": 222.2, "ts": now + 2.5}},
            )
            self.assertFalse(any("BEGIN tunnel.agent_softrouter" in l for l in captured))
            self.assertFalse(any("BEGIN tunnel.link_sr-gz" in l for l in captured))
            captured.clear()
            mod.emit_tick({}, emitted, now + 36.0, last_ts, {}, {})
            self.assertTrue(any(l.endswith(" 'obsolete'") for l in captured))
        finally:
            mod.write_lines = orig_w
        # Verify sync_agent is a no-op for type=='agent' (never invokes SSH)
        probe_api.sync_agent({"id": "ag-test", "type": "agent", "name": "Test"}, [])
        # Verify public_agents never leaks token_hash
        pub = probe_api.public_agents([{"id": "ag-1", "name": "Tokyo", "type": "agent", "token_hash": "deadbeef", "lastSeen": 0}])
        self.assertNotIn("token_hash", pub[0])
        self.assertEqual(pub[0]["type"], "agent")
        self.assertFalse(pub[0]["online"])

    def test_allow_private_ips_toggle_allows_rfc1918_and_still_blocks_loopback_metadata(self):
        import importlib.util
        allowed_priv = ("10.0.0.1", "172.16.1.2", "192.168.100.1", "100.64.1.2", "fd00::1")
        always_blocked = ("127.0.0.1", "::1", "::ffff:127.0.0.1", "169.254.169.254", "::ffff:169.254.169.254", "fe80::1", "0.0.0.0", "224.0.0.1", "64:ff9b::127.0.0.1", "2002:7f00:1::1")
        for addr in allowed_priv:
            self.assertTrue(probe_api.is_forbidden_ip(ipaddress.ip_address(addr), allow_private=False), f"Default should block {addr}")
            self.assertFalse(probe_api.is_forbidden_ip(ipaddress.ip_address(addr), allow_private=True), f"Opt-in should allow {addr}")
        for addr in always_blocked:
            self.assertTrue(probe_api.is_forbidden_ip(ipaddress.ip_address(addr), allow_private=True), f"Must ALWAYS block {addr}")
        blk = probe_api.render_portcheck_block([], allow_private=True)
        self.assertIn("# TOPO-ALLOW-PRIVATE: 1", blk)
        spec = importlib.util.spec_from_file_location("topo_agent_mod", ROOT / "agent" / "topo_agent.py")
        amod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(amod)
        amod._allow_private = True
        try:
            for addr in allowed_priv:
                self.assertFalse(amod._is_blocked_ip(addr), f"topo_agent opt-in should allow {addr}")
            for addr in always_blocked:
                self.assertTrue(amod._is_blocked_ip(addr), f"topo_agent must ALWAYS block {addr}")
        finally:
            amod._allow_private = False

    def test_sanitize_page_layout_whitelists_blocks_and_sub_options(self):
        topo = {
            "nodes": [{"id": "n1", "name": "Entry"}],
            "edges": [],
            "settings": {
                "pageLayout": {
                    "order": ["workspace", "evil_block", "telemetry"],
                    "hidden": ["telemetry", "bad_id", "footer"],
                    "kpi": {"online": True, "totalTraffic": False, "inject": "xss"},
                    "workspace": {"routeRail": False, "topoLegend": True, "hack": True},
                }
            },
        }
        clean = probe_api.sanitize_public_topology(topo)
        pl = clean["settings"]["pageLayout"]
        self.assertEqual(pl["order"][:2], ["workspace", "telemetry"])
        self.assertNotIn("evil_block", pl["order"])
        self.assertEqual(pl["hidden"], ["telemetry", "footer"])
        self.assertEqual(pl["kpi"], {"online": True, "totalTraffic": False})
        self.assertEqual(pl["workspace"], {"routeRail": False, "topoLegend": True})
        # Verify relay_exit role is accepted by sanitize_public_topology and validate_probe
        p = probe_api.validate_probe({"key": "ag-jp", "agent": "ag", "mode": "icmp", "host": "1.1.1.1", "name": "JP", "role": "relay_exit", "flag": "JP"}, [{"id": "ag", "name": "AG", "type": "agent"}])
        self.assertEqual(p["role"], "relay_exit")
        # Verify fetch_netdata_raw discards idle sockets >45s and forces a fresh connection on retry
        stale_closed = []
        class _DeadConn:
            def close(self): stale_closed.append(True)
        while not probe_api._ND_POOL.empty():
            try: probe_api._ND_POOL.get_nowait()
            except Exception: break
        probe_api._ND_POOL.put_nowait((_DeadConn(), probe_api.time.monotonic() - 120.0))
        class _OkResp:
            status = 200
            def read(self): return b'{"ok":1}'
        class _OkConn:
            def __init__(self, *a, **kw): self.timeout = kw.get("timeout")
            def request(self, *a, **kw): pass
            def getresponse(self): return _OkResp()
            def close(self): pass
        orig_hc = probe_api.http.client.HTTPConnection
        probe_api.http.client.HTTPConnection = _OkConn
        try:
            self.assertEqual(probe_api.fetch_netdata_raw("after=-30"), b'{"ok":1}')
            self.assertEqual(len(stale_closed), 1)
        finally:
            probe_api.http.client.HTTPConnection = orig_hc
            while not probe_api._ND_POOL.empty():
                try: probe_api._ND_POOL.get_nowait()
                except Exception: break

    def test_sanitize_topology_preserves_valid_node_intra_fields(self):
        out = probe_api.sanitize_public_topology({
            "nodes": [
                {"id": "ix1", "name": "ggy ix", "role": "relay_exit", "intraProbeKey": "ggy-ix-intra", "intraMs": 33.24},
                {"id": "ix2", "name": "bad", "intraProbeKey": "../evil", "intraMs": -5},
            ],
            "edges": [],
        })
        self.assertEqual(out["nodes"][0]["intraProbeKey"], "ggy-ix-intra")
        self.assertEqual(out["nodes"][0]["intraMs"], 33.2)
        self.assertNotIn("intraProbeKey", out["nodes"][1])
        self.assertNotIn("intraMs", out["nodes"][1])
        lp = probe_api.validate_probe({"key": "local-intra", "agent": "local", "mode": "icmp", "host": "8.8.8.8"}, [])
        self.assertEqual((lp["agent"], lp["mode"]), ("local", "icmp"))

    def test_sanitize_topology_validates_site_branding_and_blocks_svg_logo(self):
        good_png = "data:image/png;base64," + ("A" * 64)
        bad_svg = "data:image/svg+xml;base64,PHN2Zz48c2NyaXB0PmFsZXJ0KDEpPC9zY3JpcHQ+PC9zdmc+"
        out_ok = probe_api.sanitize_public_topology({
            "nodes": [], "edges": [],
            "settings": {"siteTitle": "My Topo", "siteSubtitle": "Custom Sub", "siteLogo": good_png}
        })
        self.assertEqual(out_ok["settings"]["siteTitle"], "My Topo")
        self.assertEqual(out_ok["settings"]["siteSubtitle"], "Custom Sub")
        self.assertEqual(out_ok["settings"]["siteLogo"], good_png)
        out_bad = probe_api.sanitize_public_topology({
            "nodes": [], "edges": [],
            "settings": {"siteTitle": "  ", "siteLogo": bad_svg}
        })
        self.assertNotIn("siteTitle", out_bad["settings"])
        self.assertNotIn("siteLogo", out_bad["settings"])


if __name__ == "__main__":
    unittest.main()
