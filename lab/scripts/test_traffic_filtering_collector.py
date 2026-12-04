"""Offline collection checks. No Docker, OVS, sudo, or network is invoked."""
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

MODULE = Path(__file__).with_name("traffic_filtering_collector.py")
if not MODULE.exists():
    MODULE = Path(__file__).parents[1] / "scripts/traffic_filtering_collector.py"
SPEC = importlib.util.spec_from_file_location("tf_collector", MODULE)
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)

HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
TCP = HEADER + " 0: 0C0AA8C0:1F90 00000000:0000 0A 0:0 00:0 0 65534 0 10\n"
TCP += " 1: 0C0AA8C0:1F91 00000000:0000 0A 0:0 00:0 0 65534 0 11\n"
PORTS = "".join(f" {n}(sw2p{n}): addr:aa:bb:cc:dd:ee:ff\n" for n in range(1, 5))
VLANS = json.dumps({"headings": ["name", "vlan_mode", "tag", "trunks"], "data": [
    ["sw2p1", "trunk", ["set", []], ["set", [10, 20]]],
    ["sw2p2", "access", 10, ["set", []]],
    ["sw2p3", "access", 20, ["set", []]],
    ["sw2p4", "trunk", ["set", []], ["set", [20, 10]]]]})


def flow(duration=1000, packets=100, port=8080, action="NORMAL", cookie="0x1"):
    return (f"cookie={cookie}, duration={duration}s, table=0, n_packets={packets}, "
            f"n_bytes={packets * 64}, priority=200,tcp,in_port=1,dl_vlan=10,"
            f"nw_src=192.168.10.11,nw_dst=192.168.10.12,tp_dst={port} actions={action}\n")


def record(text, start=20000, end=20000.02, code=0, error=None):
    return {"stdout": text, "started_ns": int(start * 1e9), "ended_ns": int(end * 1e9),
            "returncode": code, "error": error}


class FakeCollector(m.Collector):
    """Exercise full coordinator ordering while substituting channel results."""
    def execute(self, role, operation, deadline=None):
        start = self.clock[0]
        self.clock[0] += .02
        code, text = 0, ""
        if operation == "runtime":
            text = json.dumps({"boot_id": "00000000-0000-4000-8000-000000000001",
                               "pid": self.pid, "start_ticks": 869,
                               "reader_uid": 999, "reader_gid": 994})
        elif operation == "sw2-ports":
            text = PORTS
        elif operation == "sw2-vlans":
            text = VLANS
        elif operation == "hr2-tcp":
            text = TCP
        elif operation == "sw2-flows":
            duration = start + .01 - 19000
            text = flow(duration, self.counts[8080], 8080, "NORMAL", "0x1")
            text += flow(duration, self.counts[8081], 8081, "drop", "0x2")
        elif operation in {"hr1-8080", "hr1-8081", "hr2-8080", "hr2-8081"}:
            port = int(operation.split("-")[1])
            if role != "prober":
                raise AssertionError("HTTP used wrong role")
            if operation.startswith("hr1-"):
                self.counts[port] += 5
                if port == 8081:
                    code = 28
            text = (f"NTIP-HTTP-{port}\n\nNTIP_HTTP_STATUS=200\n" if not code
                    else "\nNTIP_HTTP_STATUS=000\n")
        else:
            raise AssertionError("Unexpected operation")
        item = record(text, start, self.clock[0], code)
        item.update(id=f"r{len(self.bundle['records']) + 1:04d}", role=role,
                    operation=operation, started_utc=self.timestamp(start),
                    ended_utc=self.timestamp(self.clock[0]))
        self.bundle["records"].append(item)
        self.save()
        return item


class CollectorTests(unittest.TestCase):
    _helper_implementation = staticmethod(m.trusted_helpers)
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        policy = self.repo / "lab/configs/traffic_filtering_policy.json"
        policy.parent.mkdir(parents=True)
        policy.write_bytes(b'{"schema_version":1}\n')
        self.clock = [20000.0]
        self.base = datetime(2026, 12, 4, tzinfo=timezone.utc)
        self.stamp = lambda t: (self.base + timedelta(seconds=t - 20000)).isoformat()
        patches = [
            patch.object(m.time, "monotonic", side_effect=lambda: self.clock[0]),
            patch.object(m.time, "monotonic_ns", side_effect=lambda: int(self.clock[0] * 1e9)),
            patch.object(m.time, "sleep", side_effect=lambda d: self.clock.__setitem__(0, self.clock[0] + d)),
            patch.object(m, "utc_now", side_effect=lambda: self.stamp(self.clock[0])),
            patch.object(m, "POLICY_SHA256", m.digest(policy.read_bytes())),
            patch.object(m, "trusted_helpers", return_value={"fixture": "unchanged"}),
            patch.object(m, "git", side_effect=lambda repo, *args: b"fixture-commit\n" if args[0] == "rev-parse" else policy.read_bytes()),
            patch.object(m.pwd, "getpwnam", side_effect=lambda name: SimpleNamespace(
                pw_uid=999 if name == "ntip-observer" else 996,
                pw_gid=994 if name == "ntip-observer" else 993)),
            patch.object(m.os, "getgrouplist", side_effect=lambda name, group: [group]),
        ]
        for patched in patches:
            patched.start()
            self.addCleanup(patched.stop)

    def collector(self, port=8080, cls=FakeCollector):
        folder = self.repo / ("capture-" + str(len(list(self.repo.glob("capture-*")))))
        folder.mkdir()
        obj = cls(self.repo, folder, "collect", port, True)
        obj.clock, obj.timestamp, obj.pid = self.clock, self.stamp, 178
        obj.counts = {8080: 100, 8081: 100}
        return obj

    def complete(self, port=8080):
        obj = self.collector(port)
        obj.prepare()
        obj.collect()
        return obj

    def test_full_allowed_group_has_three_requests_and_two_local_checks(self):
        obj = self.complete()
        self.assertEqual([r["operation"] for r in obj.bundle["records"] if r["role"] == "prober"],
                         ["hr2-8080", "hr1-8080", "hr1-8080", "hr1-8080", "hr2-8080"])
        self.assertTrue(all(a["http"]["success"] for a in obj.bundle["attempts"]))
        self.assertTrue(all(max(x["n_packets"] for x in a["deltas"].values()) == 5
                            for a in obj.bundle["attempts"]))
        self.assertFalse(obj.bundle["formal_validation_run"])

    def test_full_intentional_deny_is_collected_without_classification(self):
        obj = self.complete(8081)
        self.assertTrue(all(a["http"]["network_failure"] for a in obj.bundle["attempts"]))
        self.assertTrue(obj.bundle["local_before"]["http"]["success"])
        self.assertTrue(obj.bundle["local_after"]["http"]["success"])
        self.assertNotIn("diagnosis", obj.bundle)

    def test_preflight_generates_no_http(self):
        obj = self.collector()
        obj.prepare()
        self.assertFalse(any(r["role"] == "prober" for r in obj.bundle["records"]))

    def test_historical_nonzero_counter_is_zero_delta(self):
        delta = m.check_counter_window(record(flow()), record(flow(duration=1001), 20001, 20001.02))
        self.assertEqual([x["n_packets"] for x in delta.values()], [0])

    def test_counter_decrease_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "reset"):
            m.check_counter_window(record(flow()), record(flow(1001, 90), 20001, 20001.02))

    def test_rule_recreated_with_higher_counter_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "recreation"):
            m.check_counter_window(record(flow()), record(flow(.1, 110), 20001, 20001.02))

    def test_flow_definition_change_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "definitions"):
            m.check_counter_window(record(flow()), record(flow(1001, 110, action="drop"), 20001, 20001.02))

    def test_channel_errors_are_not_http_failures(self):
        for rc, text, error in [(1, "", None), (124, "\nNTIP_HTTP_STATUS=000\n", None),
                                (137, "", None), (28, "", None),
                                (28, "\nNTIP_HTTP_STATUS=000\n", "channel_timeout")]:
            self.assertFalse(m.parse_http(record(text, code=rc, error=error), 8080)["channel_valid"])

    def test_marker_mismatch_and_http_error_are_not_success(self):
        self.assertFalse(m.parse_http(record("wrong\n\nNTIP_HTTP_STATUS=200\n"), 8080)["success"])
        self.assertFalse(m.parse_http(record("\nNTIP_HTTP_STATUS=503\n", code=22), 8080)["network_failure"])

    def test_loopback_listener_is_not_data_listener(self):
        self.assertTrue(m.parse_listeners(TCP, 8080)["data_listener"])
        self.assertFalse(m.parse_listeners(TCP.replace("0C0AA8C0", "0100007F"), 8080)["data_listener"])
        self.assertTrue(m.parse_listeners(TCP.replace("0C0AA8C0", "00000000"), 8080)["data_listener"])
        with self.assertRaises(ValueError):
            m.parse_listeners("", 8080)

    def test_runtime_restart_aborts_snapshot(self):
        obj = self.collector()
        obj.snapshot()
        obj.pid = 180
        with self.assertRaisesRegex(ValueError, "restarted"):
            obj.snapshot()

    def test_late_before_snapshot_is_rejected(self):
        obj = self.complete()
        attempt = obj.bundle["attempts"][0]
        obj.lookup(attempt["probe_record"])["started_ns"] = obj.lookup(attempt["before"]["flows"])["ended_ns"] + 5_001_000_000
        with self.assertRaisesRegex(ValueError, "Before snapshot"):
            obj.check_windows()

    def test_late_after_snapshot_is_rejected(self):
        obj = self.complete()
        attempt = obj.bundle["attempts"][0]
        obj.lookup(attempt["after"]["runtime_after"])["ended_ns"] = obj.lookup(attempt["probe_record"])["ended_ns"] + 2_001_000_000
        with self.assertRaisesRegex(ValueError, "After snapshot"):
            obj.check_windows()

    def test_old_local_precheck_is_rejected(self):
        obj = self.complete()
        obj.lookup(obj.bundle["local_before"]["tcp_record"])["started_ns"] -= 11_000_000_000
        with self.assertRaisesRegex(ValueError, "Local precheck"):
            obj.check_windows()

    def test_clock_jump_and_expired_collection_are_rejected(self):
        obj = self.complete()
        first = obj.bundle["records"][0]
        first["ended_utc"] = self.stamp(20010)
        with self.assertRaisesRegex(ValueError, "Wall clock"):
            obj.check_windows()
        first["ended_utc"] = self.stamp(first["ended_ns"] / 1e9)
        self.clock[0] += 121
        with self.assertRaisesRegex(ValueError, "TTL"):
            obj.check_windows()

    def test_role_and_operation_whitelist(self):
        obj = self.collector(cls=m.Collector)
        for role, operation in [("root", "sw2-flows"), ("observer", "hr1-8080"),
                                ("prober", "sw2-flows"), ("prober", "hr1-22")]:
            with self.assertRaises(ValueError):
                obj.execute(role, operation)
        result = subprocess.CompletedProcess([], 0, b"ok", b"")
        with patch.object(m.subprocess, "run", return_value=result) as called:
            obj.execute("observer", "sw2-flows")
        argv = called.call_args.args[0]
        self.assertEqual(argv[:7], ["/usr/bin/sudo", "-n", "-H", "-u", "ntip-observer", "--", "/usr/bin/sudo"])
        self.assertEqual(argv[-3:], ["-n", m.OBSERVER, "sw2-flows"])
        self.assertNotIn("shell", called.call_args.kwargs)

    def test_failed_channel_record_is_saved(self):
        obj = self.collector(cls=m.Collector)
        with patch.object(m.subprocess, "run", side_effect=subprocess.TimeoutExpired([], 1)):
            result = obj.execute("observer", "sw2-flows")
        self.assertEqual(result["error"], "channel_timeout")
        saved = json.loads((obj.folder / "capsule.json").read_text())
        self.assertEqual(saved["records"][-1]["error"], "channel_timeout")

    def test_service_down_is_not_a_collection_channel_error(self):
        obj = self.collector()
        execute = obj.execute
        def stopped(role, operation, deadline=None):
            item = execute(role, operation, deadline)
            if operation == "hr2-tcp":
                item["stdout"] = HEADER
            elif operation in {"hr1-8080", "hr2-8080"}:
                item.update(returncode=7, stdout="\nNTIP_HTTP_STATUS=000\n")
            return item
        obj.execute = stopped
        obj.prepare()
        obj.collect()
        self.assertFalse(obj.bundle["local_before"]["listener"]["data_listener"])
        self.assertTrue(all(a["http"]["channel_valid"] for a in obj.bundle["attempts"]))

    def test_context_requires_correct_trunks(self):
        context = m.parse_context(PORTS, VLANS)
        self.assertEqual(context["ofports"]["sw2p1"], 1)
        raw = json.loads(VLANS)
        raw["data"][0][3] = ["set", [20]]
        with self.assertRaisesRegex(ValueError, "Trunk"):
            m.parse_context(PORTS, json.dumps(raw))

    def test_helper_source_installed_and_git_must_match(self):
        source_dir = self.repo / "lab/scripts"
        source_dir.mkdir()
        for stem in ("ntip_observe.sh", "ntip_probe.sh"):
            (source_dir / stem).write_bytes(b"approved\n")
        state = {"data": b"approved\n", "owner": 0}
        class Installed:
            def __init__(self, path):
                self.parents = []
            def lstat(self):
                return SimpleNamespace(st_uid=state["owner"], st_mode=0o100755)
            def stat(self):
                return SimpleNamespace(st_gid=0, st_mode=0o100755)
            def read_bytes(self):
                return state["data"]
        # setUp patches the callable; get its original implementation explicitly.
        function = self._helper_implementation
        with patch.object(m, "Path", Installed), patch.object(m, "git", return_value=b"approved\n"):
            self.assertEqual(len(function(self.repo)), 2)
            state["data"] = b"changed\n"
            with self.assertRaisesRegex(ValueError, "differs"):
                function(self.repo)
            state.update(data=b"approved\n", owner=1000)
            with self.assertRaisesRegex(ValueError, "Untrusted"):
                function(self.repo)


if __name__ == "__main__":
    unittest.main()
