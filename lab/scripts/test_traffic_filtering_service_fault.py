"""Declared synthetic service/OVS state; tests never stop real processes."""
import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import traffic_filtering_service_fault as service
from traffic_filtering_faults import baseline, identity


def fixture_identity(port, pid):
    return {"container_id": "a" * 64, "container_started_at": "2026-01-01T00:00:00Z",
            "port": port, "pid": pid, "start_ticks": pid * 10, "uid": 65534, "gid": 65534,
            "argv": ["/bin/busybox-extras", "httpd", "-f", "-c", "/dev/null", "-p",
                     f"192.168.10.12:{port}", "-h", f"/srv/ntip-http/{port}"]}


class FakeBackend:
    def __init__(self):
        first, second = fixture_identity(8080, 101), fixture_identity(8081, 102)
        self.container = {key: first[key] for key in ("container_id", "container_started_at")}
        self.state = {"container": copy.deepcopy(self.container),
                      "services": {"8080": first, "8081": second},
                      "records": {"8080": copy.deepcopy(first), "8081": copy.deepcopy(second)},
                      "contents": {"8080": "NTIP-HTTP-8080\n", "8081": "NTIP-HTTP-8081\n"}}
        flows = {identity(rule): {"definition": rule, "n_packets": 0, "n_bytes": 0,
                 "duration_s": 10, "origin_low_ns": 10, "origin_high_ns": 20}
                 for rule in baseline("1")}
        self.net = {"context": {"runtime": "fixture-process"}, "flows": flows}
        self.signals, self.starts, self.writes = [], 0, []
        self.stop_failure = None
        self.start_failure = None
        self.record_failure = False
        self.refusal_failure = False

    def inspect(self):
        return copy.deepcopy(self.state)

    def healthy(self, port):
        if self.state["services"][str(port)] is None:
            raise RuntimeError("HTTP service is unavailable")

    def unavailable(self):
        if self.refusal_failure:
            raise RuntimeError("Unexpected local probe result")
        assert self.state["services"]["8080"] is None
        return {"exit_code": 7, "stdout": "\n000", "stderr": "connection refused"}

    def signal_stop(self, expected):
        assert expected == self.state["services"]["8080"]
        if self.stop_failure == "before":
            raise RuntimeError("Signal command failed before delivery")
        self.signals.append(copy.deepcopy(expected))
        self.state["services"]["8080"] = None
        if self.stop_failure == "after":
            raise KeyboardInterrupt("Interrupted after delivery")

    def verify_signal_target(self, expected):
        assert expected == self.state["services"]["8080"]

    def start(self):
        assert self.state["services"]["8080"] is None
        if self.start_failure == "before":
            raise RuntimeError("Startup failed before launch")
        self.starts += 1
        self.state["services"]["8080"] = fixture_identity(8080, 200 + self.starts)
        if self.start_failure == "after":
            raise RuntimeError("Startup interrupted after launch")

    def save_identity(self, value):
        if self.record_failure:
            raise RuntimeError("Identity write failed")
        self.writes.append(copy.deepcopy(value))
        self.state["records"]["8080"] = copy.deepcopy(value)

    def network(self):
        return copy.deepcopy(self.net)

    def logs(self):
        return {"synthetic": True, "signal_count": len(self.signals), "starts": self.starts}


class ServiceFaultTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.folder = self.root / "faults" / "service-fixture"
        self.folder.mkdir(parents=True)
        self.path = self.folder / "manifest.json"
        self.backend = FakeBackend()

    def transaction(self):
        return service.ServiceFault(self.backend, self.path)

    def test_owned_service_lifecycle_preserves_8081_and_network(self):
        before = self.backend.inspect()
        network = self.backend.network()
        fault = self.transaction()
        fault.stop()
        self.assertEqual(fault.data["status"], "stopped")
        self.assertIsNone(self.backend.state["services"]["8080"])
        fault.recover()
        after = self.backend.inspect()
        self.assertEqual(fault.data["status"], "recovered")
        self.assertEqual(after["services"]["8081"], before["services"]["8081"])
        self.assertEqual(after["records"]["8080"], after["services"]["8080"])
        self.assertNotEqual(after["services"]["8080"]["pid"], before["services"]["8080"]["pid"])
        self.assertEqual(self.backend.network(), network)
        self.assertEqual(self.backend.starts, 1)

    def test_stale_saved_identity_blocks_stop(self):
        self.backend.state["records"]["8080"]["container_started_at"] = "old-start"
        with self.assertRaisesRegex(RuntimeError, "identity refresh"):
            self.transaction()
        self.assertEqual(self.backend.signals, [])

    def test_missing_service_requires_preparation(self):
        self.backend.state["services"]["8080"] = None
        with self.assertRaisesRegex(RuntimeError, "preparation"):
            self.transaction()

    def test_unexpected_fixture_blocks_stop(self):
        self.backend.state["contents"]["8080"] = "foreign content"
        with self.assertRaisesRegex(RuntimeError, "fixture"):
            self.transaction()

    def test_stop_intent_is_durable_before_signal(self):
        fault = self.transaction()
        original = self.backend.signal_stop
        def inspect_then_signal(expected):
            record = json.loads(self.path.read_text())
            self.assertIs(record["stop_intent"], True)
            self.assertEqual(record["status"], "stopping")
            original(expected)
        with patch.object(self.backend, "signal_stop", side_effect=inspect_then_signal):
            fault.stop()

    def test_failure_before_signal_keeps_original_pid_and_does_not_restart(self):
        original = self.backend.inspect()
        fault = self.transaction()
        self.backend.stop_failure = "before"
        with self.assertRaisesRegex(RuntimeError, "before delivery"):
            fault.stop()
        self.assertEqual(fault.data["status"], "recovered")
        self.assertEqual(self.backend.inspect(), original)
        self.assertEqual(self.backend.starts, 0)

    def test_interruption_after_signal_triggers_owned_recovery(self):
        fault = self.transaction()
        self.backend.stop_failure = "after"
        with self.assertRaises(KeyboardInterrupt):
            fault.stop()
        self.assertEqual(fault.data["status"], "recovered")
        self.assertEqual(self.backend.starts, 1)

    def test_unexpected_stop_probe_result_triggers_recovery(self):
        fault = self.transaction()
        self.backend.refusal_failure = True
        with self.assertRaisesRegex(RuntimeError, "probe result"):
            fault.stop()
        self.assertEqual(fault.data["status"], "recovered")

    def test_foreign_replacement_is_never_stopped_or_overwritten(self):
        fault = self.transaction()
        fault.stop()
        self.backend.state["services"]["8080"] = fixture_identity(8080, 999)
        with self.assertRaisesRegex(RuntimeError, "Unexpected replacement"):
            fault.recover()
        self.assertEqual(len(self.backend.signals), 1)
        self.assertEqual(self.backend.starts, 0)
        self.assertEqual(self.backend.writes, [])

    def test_8081_identity_drift_stops_recovery(self):
        fault = self.transaction()
        fault.stop()
        self.backend.state["services"]["8081"] = fixture_identity(8081, 888)
        with self.assertRaisesRegex(RuntimeError, "8081 identity"):
            fault.recover()
        self.assertEqual(self.backend.starts, 0)

    def test_network_drift_stops_recovery_without_starting(self):
        fault = self.transaction()
        fault.stop()
        self.backend.net["context"]["runtime"] = "new-process"
        with self.assertRaisesRegex(RuntimeError, "context changed"):
            fault.recover()
        self.assertEqual(self.backend.starts, 0)

    def test_restart_before_launch_failure_retains_recoverable_manifest(self):
        fault = self.transaction()
        fault.stop()
        self.backend.start_failure = "before"
        with self.assertRaises(RuntimeError):
            fault.recover()
        self.assertEqual(json.loads(self.path.read_text())["status"], "recovery_failed")
        self.backend.start_failure = None
        fault.recover()
        self.assertEqual(fault.data["status"], "recovered")

    def test_restart_after_launch_interruption_can_resume_without_second_start(self):
        fault = self.transaction()
        fault.stop()
        self.backend.start_failure = "after"
        with self.assertRaises(RuntimeError):
            fault.recover()
        self.assertTrue(fault.data["restart_intent"])
        self.backend.start_failure = None
        fault.recover()
        self.assertEqual(self.backend.starts, 1)
        self.assertEqual(fault.data["status"], "recovered")

    def test_record_write_interruption_can_resume(self):
        fault = self.transaction()
        fault.stop()
        self.backend.record_failure = True
        with self.assertRaises(RuntimeError):
            fault.recover()
        self.backend.record_failure = False
        fault.recover()
        self.assertEqual(self.backend.starts, 1)
        self.assertEqual(fault.data["status"], "recovered")

    def test_recovery_is_idempotent(self):
        fault = self.transaction()
        fault.stop()
        fault.recover()
        pid = self.backend.inspect()["services"]["8080"]["pid"]
        fault.recover()
        self.assertEqual(self.backend.starts, 1)
        self.assertEqual(self.backend.inspect()["services"]["8080"]["pid"], pid)

    def test_container_restart_blocks_recovery(self):
        fault = self.transaction()
        fault.stop()
        self.backend.state["container"]["container_started_at"] = "new-start"
        with self.assertRaisesRegex(RuntimeError, "Container identity changed"):
            fault.recover()

    def test_process_reuse_before_signal_is_rejected_by_real_backend(self):
        ovs = type("OVS", (), {"commands": []})()
        backend = service.Backend(ovs, self.backend.container)
        original = fixture_identity(8080, 101)
        changed = copy.deepcopy(original)
        changed["start_ticks"] += 1
        with patch.object(service.http, "service_identity", return_value=changed), \
             patch.object(service.http, "execute") as execute:
            with self.assertRaisesRegex(RuntimeError, "identity changed before signal"):
                backend.signal_stop(original)
        execute.assert_not_called()

    def test_helpers_are_pinned_to_container_id_and_restored_after_exception(self):
        previous = service.http.HR2
        backend = service.Backend(type("OVS", (), {"commands": []})(), self.backend.container)
        with patch.object(service.http, "container_identity", return_value=self.backend.container):
            with self.assertRaisesRegex(RuntimeError, "test failure"):
                with backend.pinned():
                    self.assertEqual(service.http.HR2, "a" * 64)
                    raise RuntimeError("test failure")
        self.assertEqual(service.http.HR2, previous)

    def test_stop_shell_has_valid_syntax_and_rejects_pid_one(self):
        result = subprocess.run(["/bin/sh", "-n", "-c", service.STOP_SCRIPT], capture_output=True)
        self.assertEqual(result.returncode, 0)
        result = subprocess.run(["/bin/sh", "-c", service.STOP_SCRIPT, "test", "1", "10", "verify"],
                                capture_output=True)
        self.assertEqual(result.returncode, 65)

    def test_recovery_loads_the_original_service_manifest(self):
        fault = self.transaction()
        fault.stop()
        with patch.object(service, "STATE", self.root):
            loaded = service.load_fault(self.backend, self.path)
        loaded.recover()
        self.assertEqual(loaded.data["status"], "recovered")

    def test_manifest_cannot_target_a_different_service(self):
        fault = self.transaction()
        fault.data["before"]["services"]["8080"]["argv"][-1] = "/foreign/server"
        fault.save()
        with patch.object(service, "STATE", self.root):
            with self.assertRaisesRegex(RuntimeError, "approved service"):
                service.load_fault(self.backend, self.path)

    def test_manifest_cannot_target_pid_one(self):
        fault = self.transaction()
        fault.data["before"]["services"]["8080"]["pid"] = 1
        fault.save()
        with patch.object(service, "STATE", self.root):
            with self.assertRaisesRegex(RuntimeError, "approved service"):
                service.load_fault(self.backend, self.path)


if __name__ == "__main__":
    unittest.main()
