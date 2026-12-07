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
            "edges": [{"id": "e1", "from": "n1", "to": "n2", "ipMask": "2001:db8::1", "warnMs": 15, "badMs": 30, "host": "secret.example.com"}],
        }
        clean = probe_api.sanitize_public_topology(topo)
        self.assertEqual(clean["nodes"][0]["subtitle"], "")
        self.assertNotIn("secret", clean["nodes"][0])
        self.assertEqual(clean["edges"][0]["ipMask"], "已脱敏")
        self.assertEqual(clean["edges"][0]["warnMs"], 15)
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

    def test_ssh_cmd_has_double_dash_separator(self):
        cmd = probe_api.ssh_cmd({"ssh": "user@198.51.100.1", "ssh_port": 2222})
        self.assertEqual(cmd[-2:], ["--", "user@198.51.100.1"])


if __name__ == "__main__":
    unittest.main()
