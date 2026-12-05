"""Synthetic-capsule gate checks. No Docker, OVS, sudo or network is used."""
from contextlib import ExitStack, redirect_stdout, redirect_stderr
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from io import StringIO
import json
import re
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import traffic_filtering_collector as collector
import traffic_filtering_diagnosis as diagnosis

HEADER = "  sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
PORTS = "".join(f" {n}(sw2p{n}): addr:aa:bb:cc:dd:ee:ff\n" for n in range(1, 5))
VLANS = json.dumps({"headings": ["name", "vlan_mode", "tag", "trunks"], "data": [
    ["sw2p1", "trunk", ["set", []], ["set", [10, 20]]],
    ["sw2p2", "access", 10, ["set", []]],
    ["sw2p3", "access", 20, ["set", []]],
    ["sw2p4", "trunk", ["set", []], ["set", [10, 20]]]]})


def fixture(port=8080, fault=None, service=True, unexplained_timeout=False):
    """Use the real collector with simulated command responses and a fixed clock."""
    clock = [20_000_000_000_000]
    start_ns = clock[0]
    base = datetime(2030, 1, 1, tzinfo=timezone.utc)
    stamp = lambda: (base + timedelta(seconds=(clock[0] - start_ns) / 1e9)).isoformat()
    def sleep(seconds):
        clock[0] += round(seconds * 1e9)
    counts = {"normal": 100, "permit": 100, "deny": 100, "fault": 0}
    helpers = {name: {"source_sha256": letter * 64, "installed_sha256": letter * 64,
                       "mode": "0755", "owner": "root:root", "path": path}
               for name, path, letter in (("ntip_observe.sh", collector.OBSERVER, "a"),
                                           ("ntip_probe.sh", collector.PROBER, "b"))}
    runtime = {"boot_id": "00000000-0000-4000-8000-000000000001", "pid": 178,
               "start_ticks": 869, "reader_uid": 999, "reader_gid": 994}

    def flow(cookie, priority, action, packets, match="", duration=None):
        age = clock[0] / 1e9 - 19000 - .01 if duration is None else duration
        return (f"cookie={cookie}, duration={age:.6f}s, table=0, n_packets={packets}, "
                f"n_bytes={packets * 64}, priority={priority}{match} actions={action}\n")

    def command(argv, **kwargs):
        operation = argv[-1]
        remote = operation.startswith("hr1-")
        blocked = remote and (port == 8081 or fault in {"specific", "broad"} or unexplained_timeout)
        sleep(1 if blocked else .02)
        code, text, stderr = 0, "", ""
        if operation == collector.RUNTIME_CODE:
            text = json.dumps(runtime)
        elif operation == "sw2-ports":
            text = PORTS
        elif operation == "sw2-vlans":
            text = VLANS
        elif operation == "hr2-tcp":
            text = HEADER
            for target in (8080, 8081):
                if target == 8080 and not service:
                    continue
                text += f" 0: 0C0AA8C0:{target:04X} 00000000:0000 0A 0:0 00:0 0 65534 0 10\n"
        elif operation == "sw2-flows":
            common = ",tcp,in_port=1,dl_vlan=10,nw_src=192.168.10.11,nw_dst=192.168.10.12"
            text = flow("0x0", 0, "NORMAL", counts["normal"])
            text += flow("0x4e54495001000001", 200, "NORMAL", counts["permit"], common + ",tp_dst=8080")
            text += flow("0x4e54495001000002", 200, "drop", counts["deny"], common + ",tp_dst=8081")
            if fault:
                match = (common.replace("nw_src=192.168.10.11", "nw_src=192.168.10.0/24")
                         if fault == "broad" else common + ",tp_dst=8080")
                text += flow("0x4e54495002000001", 100 if fault == "lower" else 300,
                             "drop", counts["fault"], match)
        elif operation in {"hr1-8080", "hr1-8081", "hr2-8080", "hr2-8081"}:
            target = int(operation.split("-")[1])
            if remote:
                if target == 8081:
                    counts["deny"] += 1
                elif fault in {"specific", "broad"}:
                    counts["fault"] += 1
                else:
                    counts["permit"] += 6
                    counts["normal"] += 6
            code = 28 if blocked else 7 if target == 8080 and not service else 0
            text = f"NTIP-HTTP-{target}\n\nNTIP_HTTP_STATUS=200\n" if code == 0 else "\nNTIP_HTTP_STATUS=000\n"
            stderr = "synthetic curl failure" if code else ""
        else:
            raise AssertionError("Unexpected command in synthetic fixture")
        return subprocess.CompletedProcess(argv, code, text.encode(), stderr.encode())

    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        root = Path(directory)
        policy = root / "lab/configs/traffic_filtering_policy.json"
        policy.parent.mkdir(parents=True)
        policy.write_text(json.dumps(diagnosis.APPROVED_POLICY, indent=2) + "\n")
        patches = [
            patch.object(collector.time, "monotonic", side_effect=lambda: clock[0] / 1e9),
            patch.object(collector.time, "monotonic_ns", side_effect=lambda: clock[0]),
            patch.object(collector.time, "sleep", side_effect=sleep),
            patch.object(collector, "utc_now", side_effect=stamp),
            patch.object(collector, "git", side_effect=lambda repo, *args: b"f" * 40 + b"\n"
                         if args[0] == "rev-parse" else policy.read_bytes()),
            patch.object(collector, "trusted_helpers", return_value=helpers),
            patch.object(collector.pwd, "getpwnam", side_effect=lambda name: SimpleNamespace(
                pw_uid=999 if name == "ntip-observer" else 996,
                pw_gid=994 if name == "ntip-observer" else 993)),
            patch.object(collector.os, "getgrouplist", side_effect=lambda name, gid: [gid]),
            patch.object(collector.subprocess, "run", side_effect=command),
        ]
        for item in patches:
            stack.enter_context(item)
        folder = root / "tf-collect-synthetic-fixture"
        folder.mkdir()
        obj = collector.Collector(root, folder, "collect", port, True)
        obj.prepare()
        obj.collect()
        obj.bundle.update(status="evidence_collected", ended_utc=stamp(), ended_ns=clock[0])
        return deepcopy(obj.bundle)


def shift_synthetic_records(bundle, first_id, seconds):
    """Build a declared synthetic timing fault, preserving other clock relations."""
    start = next(i for i, record in enumerate(bundle["records"]) if record["id"] == first_id)
    for record in bundle["records"][start:]:
        for edge in ("started", "ended"):
            record[edge + "_ns"] += round(seconds * 1e9)
            record[edge + "_utc"] = (datetime.fromisoformat(record[edge + "_utc"])
                                      + timedelta(seconds=seconds)).isoformat()
        if record["operation"] == "sw2-flows":
            record["stdout"] = re.sub(r"duration=([0-9.]+)s",
                lambda match: f"duration={float(match[1]) + seconds:.6f}s", record["stdout"])
    bundle["ended_ns"] += round(seconds * 1e9)
    bundle["ended_utc"] = (datetime.fromisoformat(bundle["ended_utc"])
                           + timedelta(seconds=seconds)).isoformat()


def rebuild_synthetic_flow_summaries(bundle):
    records = {record["id"]: record for record in bundle["records"]}
    snapshots = [bundle["initial_snapshot"], bundle["final_snapshot"]]
    for attempt in bundle["attempts"]:
        snapshots += [attempt["before"], *attempt["after_polls"]]
    for snapshot in snapshots:
        parsed = collector.parse_flows(records[snapshot["flows"]]["stdout"])
        snapshot["definition_sha256"] = collector.digest(collector.canonical(sorted(parsed)))
    for attempt in bundle["attempts"]:
        attempt["after"] = deepcopy(attempt["after_polls"][-1])
        attempt["deltas"] = collector.check_counter_window(
            records[attempt["before"]["flows"]], records[attempt["after"]["flows"]])


class EvidenceGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixtures = {
            "allow": fixture(), "deny": fixture(8081),
            "specific": fixture(fault="specific"), "lower": fixture(fault="lower"),
            "broad": fixture(fault="broad"), "service": fixture(service=False),
            "timeout": fixture(unexplained_timeout=True),
        }

    def setUp(self):
        self.bundle = deepcopy(self.fixtures["allow"])

    def check(self, expected, bundle=None, **kwargs):
        item = self.bundle if bundle is None else bundle
        options = {"mode": "controlled", "evaluated_at": item["ended_utc"]}
        options.update(kwargs)
        if options["mode"] == "live" and "evaluated_at" not in kwargs:
            options["evaluated_at"] = None
        with patch.object(diagnosis, "datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime.fromisoformat(item["ended_utc"])
            result = diagnosis.evaluate(item, **options)
        self.assertEqual(result["classification"], expected, result)
        return result

    def raw(self, operation, occurrence=0):
        return [r for r in self.bundle["records"] if r["operation"] == operation][occurrence]

    def test_all_six_network_service_cases(self):
        for name, expected in (("allow", "allowed_expected"), ("deny", "expected_policy_block"),
                               ("specific", "unintended_block"), ("lower", "allowed_expected"),
                               ("broad", "unintended_block"), ("service", "service_unavailable")):
            with self.subTest(name=name):
                result = self.check(expected, deepcopy(self.fixtures[name]))
                self.assertEqual(result["evidence_gate"], "passed")
                self.assertEqual(result["subtype"], "shadowing" if name == "broad" else None)

    def test_timeout_without_drop_is_unclassified(self):
        self.check("unclassified", deepcopy(self.fixtures["timeout"]))

    def test_missing_required_record_is_insufficient(self):
        missing = self.bundle["attempts"][0]["before"]["flows"]
        self.bundle["records"] = [r for r in self.bundle["records"] if r["id"] != missing]
        self.check("insufficient_evidence")

    def test_stale_evidence_is_rejected_without_rewriting_source(self):
        original = deepcopy(self.bundle)
        late = diagnosis.timestamp(self.bundle["started_utc"]) + timedelta(seconds=121)
        result = self.check("insufficient_evidence", evaluated_at=late.isoformat())
        self.assertIn("stale", result["reason"])
        self.assertEqual(self.bundle, original)

    def test_historical_mode_is_explicit(self):
        result = self.check("allowed_expected", mode="historical")
        self.assertFalse(result["is_live"])
        self.assertEqual(result["evaluation_mode"], "historical")

    def test_live_mode_requires_current_runtime_and_helpers(self):
        self.check("insufficient_evidence", mode="live")
        result = self.check("allowed_expected", mode="live", current_runtime=self.bundle["ovs_identity"],
                            current_helpers=self.bundle["helpers"])
        self.assertTrue(result["is_live"])

    def test_current_ovs_restart_is_rejected(self):
        changed = dict(self.bundle["ovs_identity"], pid=999)
        self.check("insufficient_evidence", mode="live", current_runtime=changed,
                   current_helpers=self.bundle["helpers"])

    def test_helper_drift_is_rejected(self):
        changed = deepcopy(self.bundle["helpers"])
        changed["ntip_probe.sh"]["source_sha256"] = "c" * 64
        self.check("insufficient_evidence", mode="live", current_runtime=self.bundle["ovs_identity"],
                   current_helpers=changed)

    def test_policy_content_cannot_reuse_old_hash(self):
        self.bundle["policy"]["content"]["rules"][0]["expected_action"] = "deny"
        self.check("insufficient_evidence")

    def test_wrong_policy_hash_is_rejected(self):
        self.bundle["policy"]["sha256"] = "0" * 64
        self.check("insufficient_evidence")

    def test_shortened_attempt_list_is_rejected(self):
        self.bundle["attempts"].pop()
        self.check("insufficient_evidence")

    def test_reused_record_is_rejected(self):
        self.bundle["attempts"][1]["before"] = self.bundle["attempts"][0]["before"]
        self.check("insufficient_evidence")

    def test_unknown_command_is_rejected(self):
        self.raw("sw2-flows")["argv"].append("extra")
        self.check("insufficient_evidence")

    def test_failed_passive_channel_is_rejected(self):
        self.raw("sw2-flows")["returncode"] = 1
        self.check("insufficient_evidence")

    def test_missing_http_trailer_is_not_network_failure(self):
        self.raw("hr1-8080")["stdout"] = "Docker exec failed"
        self.check("insufficient_evidence")

    def test_cached_http_summary_is_recomputed(self):
        self.bundle["attempts"][0]["http"]["success"] = False
        self.check("insufficient_evidence")

    def test_cached_local_summary_is_recomputed(self):
        self.bundle["local_before"]["listener"]["data_listener"] = False
        self.check("insufficient_evidence")

    def test_cached_deltas_are_recomputed(self):
        delta = self.bundle["attempts"][0]["deltas"]
        delta[next(iter(delta))]["n_packets"] += 1
        self.check("insufficient_evidence")

    def test_counter_decrease_is_rejected(self):
        record = self.raw("sw2-flows", 2)
        record["stdout"] = record["stdout"].replace("n_packets=106", "n_packets=1")
        result = self.check("insufficient_evidence")
        self.assertIn("reset", result["reason"])

    def test_rule_recreation_is_rejected(self):
        record = self.raw("sw2-flows", 2)
        record["stdout"] = re.sub(r"duration=[0-9.]+s", "duration=0.001s", record["stdout"])
        self.check("insufficient_evidence")

    def test_runtime_change_inside_capsule_is_rejected(self):
        record = self.raw("runtime", 3)
        data = json.loads(record["stdout"])
        data["pid"] += 1
        record["stdout"] = json.dumps(data)
        self.check("insufficient_evidence")

    def test_non_observer_runtime_reader_is_rejected(self):
        record = self.raw("runtime")
        data = json.loads(record["stdout"])
        data["reader_uid"] = 0
        record["stdout"] = json.dumps(data)
        self.check("insufficient_evidence")

    def test_monotonic_order_is_required(self):
        self.bundle["records"][1]["started_ns"] = 0
        self.check("insufficient_evidence")

    def test_clock_jump_is_rejected(self):
        self.bundle["records"][2]["ended_utc"] = self.bundle["ended_utc"]
        self.check("insufficient_evidence")

    def test_unfinished_collection_is_rejected(self):
        self.bundle["status"] = "collecting"
        self.check("insufficient_evidence")

    def test_limits_cannot_be_relaxed_in_capsule(self):
        self.bundle["limits"]["after_s"] = 999
        self.check("insufficient_evidence")

    def test_hash_sidecar_detects_file_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capsule.json"
            path.write_text(json.dumps(self.bundle))
            path.with_suffix(".sha256").write_text(diagnosis.digest(path.read_bytes()) + "  capsule.json\n")
            data, _ = diagnosis.load_capsule(path)
            self.assertEqual(data, self.bundle)
            path.write_text(path.read_text() + " ")
            with self.assertRaises(diagnosis.InvalidEvidence):
                diagnosis.load_capsule(path)

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaises(diagnosis.InvalidEvidence):
            diagnosis.strict_json('{"records": [], "records": []}')

    def test_measurement_windows_are_enforced(self):
        for kind in ("before", "after", "local_before", "local_after"):
            with self.subTest(window=kind):
                self.bundle = deepcopy(self.fixtures["allow"])
                first = self.bundle["attempts"][0]
                if kind == "before":
                    key, delay, reason = first["probe_record"], 5.1, "Before-flow"
                elif kind == "after":
                    key, delay, reason = first["after"]["runtime_before"], 2.1, "After-flow"
                elif kind == "local_before":
                    key, delay, reason = first["before"]["runtime_before"], 10.1, "Local precheck"
                else:
                    key, delay, reason = self.bundle["local_after"]["tcp_record"], 10.1, "Local postcheck"
                shift_synthetic_records(self.bundle, key, delay)
                result = self.check("insufficient_evidence")
                self.assertIn(reason, result["reason"])

    def test_inter_attempt_pause_is_enforced(self):
        key = self.bundle["attempts"][1]["before"]["runtime_before"]
        shift_synthetic_records(self.bundle, key, -.5)
        result = self.check("insufficient_evidence")
        self.assertIn("pause", result["reason"])

    def test_ttl_exact_boundary(self):
        start = diagnosis.timestamp(self.bundle["started_utc"])
        self.check("allowed_expected", evaluated_at=(start + timedelta(seconds=120)).isoformat())
        self.check("insufficient_evidence", evaluated_at=(start + timedelta(seconds=120.001)).isoformat())

    def test_invalid_runtime_field_types_are_rejected(self):
        original = deepcopy(self.bundle)
        for field, value in (("boot_id", None), ("boot_id", 5), ("reader_uid", True)):
            with self.subTest(field=field, value=value):
                self.bundle = deepcopy(original)
                record = self.raw("runtime")
                data = json.loads(record["stdout"])
                data[field] = value
                record["stdout"] = json.dumps(data)
                self.check("insufficient_evidence")

    def test_unsupported_profile_cannot_bypass_stale_gate(self):
        for record in self.bundle["records"]:
            if record["operation"] == "sw2-flows":
                record["stdout"] = record["stdout"].replace("tp_dst=8080 actions=NORMAL", "tp_dst=8080 actions=group:1")
        rebuild_synthetic_flow_summaries(self.bundle)
        result = self.check("unclassified")
        self.assertEqual(result["evidence_gate"], "passed")
        late = diagnosis.timestamp(self.bundle["started_utc"]) + timedelta(seconds=121)
        result = self.check("insufficient_evidence", evaluated_at=late.isoformat())
        self.assertIn("stale", result["reason"])

    def test_supplied_clock_cannot_be_labelled_live(self):
        result = self.check("insufficient_evidence", mode="live", evaluated_at=self.bundle["ended_utc"],
                            current_runtime=self.bundle["ovs_identity"], current_helpers=self.bundle["helpers"])
        self.assertIn("supplied clock", result["reason"])

    def test_missing_metadata_is_rejected(self):
        for key in ("python", "git_head", "collector_sha256"):
            with self.subTest(key=key):
                item = deepcopy(self.bundle)
                del item["code"][key]
                self.check("insufficient_evidence", item)

    def test_live_cli_records_helper_verification_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "capsule.json"
            path.write_text(json.dumps(self.bundle))
            path.with_suffix(".sha256").write_text(diagnosis.digest(path.read_bytes()) + "  capsule.json\n")
            with patch.object(diagnosis.Path, "home", return_value=root), \
                    patch.object(diagnosis, "read_current_runtime", return_value=self.bundle["ovs_identity"]), \
                    patch.object(diagnosis, "trusted_helpers", side_effect=subprocess.CalledProcessError(1, ["git", "show"])), \
                    patch.object(diagnosis.sys, "argv", ["diagnosis", str(path)]), \
                    patch.object(diagnosis.os, "geteuid", side_effect=[1000, path.stat().st_uid]), \
                    redirect_stdout(StringIO()):
                self.assertEqual(diagnosis.main(), 2)
            reports = list((root / ".local/state/ntip/traffic-filtering/diagnoses").glob("*.json"))
            self.assertEqual(len(reports), 1)
            self.assertEqual(json.loads(reports[0].read_text())["result"]["classification"], "insufficient_evidence")

    def test_historical_cli_saves_unique_reports_without_current_lab_reads(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "capsule.json"
            path.write_text(json.dumps(self.bundle))
            path.with_suffix(".sha256").write_text(diagnosis.digest(path.read_bytes()) + "  capsule.json\n")
            with patch.object(diagnosis.os, "geteuid", return_value=path.stat().st_uid), \
                    patch.object(diagnosis.Path, "home", return_value=root), \
                    patch.object(diagnosis, "read_current_runtime", side_effect=AssertionError("Unexpected lab read")), \
                    patch.object(diagnosis, "trusted_helpers", side_effect=AssertionError("Unexpected helper read")), \
                    patch.object(diagnosis.sys, "argv", ["diagnosis", str(path), "--at-collection-end"]), \
                    redirect_stdout(StringIO()):
                # The cloud executor may run as root; bypass only the CLI guard.
                with patch.object(diagnosis.os, "geteuid", side_effect=[1000, path.stat().st_uid]):
                    self.assertEqual(diagnosis.main(), 0)
                with patch.object(diagnosis.os, "geteuid", side_effect=[1000, path.stat().st_uid]):
                    self.assertEqual(diagnosis.main(), 0)
            reports = list((root / ".local/state/ntip/traffic-filtering/diagnoses").glob("*.json"))
            self.assertEqual(len(reports), 2)
            result = json.loads(reports[0].read_text())["result"]
            self.assertEqual(result["classification"], "allowed_expected")
            self.assertFalse(result["is_live"])


if __name__ == "__main__":
    unittest.main()
