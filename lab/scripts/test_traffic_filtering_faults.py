"""Safety cases using a declared in-memory OVS model; no sudo or network."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import traffic_filtering_faults as faults


class FakeOVS:
    def __init__(self):
        self.commands = []
        self.flows = {}
        self.environment = {"runtime": "same-process", "ports": "same-ports"}
        self.add_failure = None
        self.delete_failure = False
        self.adds, self.deletes = [], []
        for item in faults.baseline("1"):
            self.insert(item)

    def insert(self, value):
        self.flows[faults.identity(value)] = {
            "definition": copy.deepcopy(value), "n_packets": 10, "n_bytes": 600,
            "duration_s": 20, "origin_low_ns": 100, "origin_high_ns": 200,
        }

    def snapshot(self, bridge):
        return copy.deepcopy(self.flows)

    def context(self, bridge):
        return copy.deepcopy(self.environment)

    def add(self, bridge, value):
        self.adds.append(copy.deepcopy(value))
        if self.add_failure == "before":
            raise TimeoutError("Command timed out before application")
        self.insert(value)
        if self.add_failure == "after":
            raise TimeoutError("Command timed out after application")

    def delete(self, bridge, value):
        self.deletes.append(copy.deepcopy(value))
        if self.delete_failure:
            raise RuntimeError("Delete channel failed")
        self.flows.pop(faults.identity(value), None)


class FakeSwitches(FakeOVS):
    def __init__(self):
        super().__init__()
        self.tables = {"sw2": self.flows}
        self.tokens = {}
        self.mutations = []

    def snapshot(self, bridge):
        return copy.deepcopy(self.tables[bridge])

    def context(self, bridge):
        return {"runtime": "same-process", "bridge": bridge, "ports": "same-ports"}

    def add(self, bridge, value):
        self.flows = self.tables[bridge]
        self.mutations.append(("add", bridge))
        super().add(bridge, value)

    def delete(self, bridge, value):
        self.flows = self.tables[bridge]
        self.mutations.append(("delete", bridge))
        super().delete(bridge, value)

    def vsctl(self, *args):
        if args[:2] == ("--", "add-br"):
            name = args[2]
            self.tables[name] = {}
            self.flows = self.tables[name]
            self.insert(faults.baseline("LOCAL")[0])
            self.tokens[name] = args[-1].split("=", 1)[1]
        elif args[0] == "list-ports":
            return ""
        elif args[0] == "get":
            return json.dumps(self.tokens[args[2]])
        elif args[0] == "del-br":
            self.tables.pop(args[1])
        else:
            raise AssertionError(args)
        return ""


class FaultSafetyTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.ovs = FakeOVS()

    def transaction(self, planned=None):
        return faults.Transaction(self.ovs, self.root / "manifest.json", "sw2",
                                  planned or [faults.fault("specific-drop", "1")])

    def test_failure_after_first_add_preserves_baseline_and_unrelated_flow(self):
        foreign = faults.rule(0xABC, 49, "1", 9191)
        self.ovs.insert(foreign)
        original = self.ovs.snapshot("sw2")
        transaction = self.transaction([
            faults.fault("specific-drop", "1"),
            faults.rule(faults.FAULT_PREFIX + 2, 100, "1", 8080),
        ])
        with self.assertRaisesRegex(RuntimeError, "Deliberate failure"):
            transaction.apply(fail_after=1)
        self.assertEqual(self.ovs.flows, original)
        self.assertEqual(len(self.ovs.adds), 1)
        self.assertEqual(self.ovs.deletes, self.ovs.adds)
        self.assertEqual(transaction.data["status"], "recovered")

    def test_successful_fault_remains_until_explicit_recovery(self):
        original = self.ovs.snapshot("sw2")
        transaction = self.transaction()
        transaction.apply()
        self.assertEqual(len(self.ovs.flows), 4)
        self.assertEqual(transaction.data["status"], "active")
        transaction.recover()
        self.assertEqual(self.ovs.flows, original)

    def test_intent_is_saved_before_mutation(self):
        transaction = self.transaction()
        def inspect(bridge, value):
            import json
            manifest = json.loads(transaction.path.read_text())
            self.assertEqual(manifest["status"], "applying")
            self.assertEqual(manifest["intents"], [value])
            self.ovs.insert(value)
        with patch.object(self.ovs, "add", side_effect=inspect):
            transaction.apply()

    def test_timeout_after_application_removes_uncertain_addition(self):
        original = self.ovs.snapshot("sw2")
        transaction = self.transaction()
        self.ovs.add_failure = "after"
        with self.assertRaises(TimeoutError):
            transaction.apply()
        self.assertEqual(self.ovs.flows, original)
        self.assertEqual(len(self.ovs.deletes), 1)

    def test_timeout_before_application_does_not_delete_other_flows(self):
        original = self.ovs.snapshot("sw2")
        transaction = self.transaction()
        self.ovs.add_failure = "before"
        with self.assertRaises(TimeoutError):
            transaction.apply()
        self.assertEqual(self.ovs.flows, original)
        self.assertEqual(self.ovs.deletes, [])

    def test_same_cookie_collision_blocks_addition(self):
        self.ovs.insert(faults.rule(faults.FAULT_PREFIX + 1, 70, "1", 9999))
        with self.assertRaisesRegex(RuntimeError, "Cookie collision"):
            self.transaction()
        self.assertEqual(self.ovs.adds, [])

    def test_identical_slot_with_different_cookie_blocks_addition(self):
        value = faults.fault("specific-drop", "1")
        value.update(cookie="0x123", actions="NORMAL")
        self.ovs.insert(value)
        with self.assertRaisesRegex(RuntimeError, "Match/priority collision"):
            self.transaction()

    def test_planned_rules_cannot_collide_with_each_other(self):
        value = faults.fault("specific-drop", "1")
        with self.assertRaisesRegex(RuntimeError, "Cookie collision"):
            self.transaction([value, value])

    def test_changed_runtime_prevents_cleanup(self):
        transaction = self.transaction()
        transaction.apply()
        self.ovs.environment["runtime"] = "new-process"
        with self.assertRaisesRegex(RuntimeError, "context changed"):
            transaction.recover()
        self.assertEqual(self.ovs.deletes, [])

    def test_unexplained_foreign_addition_prevents_cleanup(self):
        transaction = self.transaction()
        transaction.apply()
        self.ovs.insert(faults.rule(0xABC, 45, "1", 9191))
        with self.assertRaisesRegex(RuntimeError, "definitions changed"):
            transaction.recover()
        self.assertEqual(self.ovs.deletes, [])

    def test_changed_fault_actions_are_not_blindly_deleted(self):
        transaction = self.transaction()
        transaction.apply()
        value = faults.fault("specific-drop", "1")
        self.ovs.flows.pop(faults.identity(value))
        value["actions"] = "NORMAL"
        self.ovs.insert(value)
        with self.assertRaises(RuntimeError):
            transaction.recover()
        self.assertEqual(self.ovs.deletes, [])

    def test_missing_original_flow_stops_recovery(self):
        transaction = self.transaction()
        transaction.apply()
        self.ovs.flows.pop(faults.identity(faults.baseline("1")[0]))
        with self.assertRaises(RuntimeError):
            transaction.recover()
        self.assertEqual(self.ovs.deletes, [])

    def test_original_counter_reset_stops_recovery(self):
        transaction = self.transaction()
        transaction.apply()
        self.ovs.flows[faults.identity(faults.baseline("1")[0])]["n_packets"] = 0
        with self.assertRaisesRegex(RuntimeError, "counter reset"):
            transaction.recover()

    def test_original_recreation_stops_recovery_even_with_higher_counters(self):
        transaction = self.transaction()
        transaction.apply()
        value = self.ovs.flows[faults.identity(faults.baseline("1")[0])]
        value.update(origin_low_ns=300, origin_high_ns=400, n_packets=100)
        with self.assertRaisesRegex(RuntimeError, "re-created"):
            transaction.recover()

    def test_failed_cleanup_retains_manifest_and_failure(self):
        transaction = self.transaction()
        self.ovs.delete_failure = True
        with self.assertRaisesRegex(RuntimeError, "Recovery failed"):
            transaction.apply(fail_after=1)
        import json
        manifest = json.loads(transaction.path.read_text())
        self.assertEqual(manifest["status"], "recovery_failed")
        self.assertEqual(len(self.ovs.flows), 4)
        self.assertIn("Delete channel failed", manifest["recovery_error"])

    def test_recovery_can_resume_after_delete_channel_failure(self):
        transaction = self.transaction()
        self.ovs.delete_failure = True
        with self.assertRaises(RuntimeError):
            transaction.apply(fail_after=1)
        self.ovs.delete_failure = False
        transaction.recover()
        self.assertEqual(len(self.ovs.flows), 3)

    def test_deleted_fault_is_safe_to_recover_again(self):
        transaction = self.transaction()
        transaction.apply()
        transaction.recover()
        deletes = len(self.ovs.deletes)
        transaction.recover()
        self.assertEqual(len(self.ovs.deletes), deletes)

    def test_cleanup_selector_has_full_cookie_table_priority_match(self):
        text = faults.encode(faults.fault("specific-drop", "7"), delete=True)
        self.assertIn("cookie=0x4e54495002000001/0xffffffffffffffff", text)
        for field in ("table=0", "priority=300", "in_port=7", "tcp", "dl_vlan=10",
                      "nw_src=192.168.10.11", "nw_dst=192.168.10.12", "tp_dst=8080"):
            self.assertIn(field, text)
        self.assertNotIn("actions=", text)

    def test_strict_is_present_in_the_actual_delete_argv(self):
        ovs = faults.OVS()
        result = type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})()
        with patch.object(faults.subprocess, "run", return_value=result) as run:
            ovs.delete("sw2", faults.fault("lower-drop", "3"))
        argv = run.call_args.args[0]
        self.assertIn("--strict", argv)
        self.assertEqual(argv[-3:-1], ["del-flows", "sw2"])
        self.assertTrue(argv[-1].startswith("cookie="))

    def test_shared_lock_rejects_simultaneous_operation(self):
        with faults.operation_lock(self.root):
            with self.assertRaisesRegex(RuntimeError, "operation lock"):
                with faults.operation_lock(self.root):
                    self.fail("Lock should be held")

    def test_operation_lock_symlink_is_rejected(self):
        target = self.root / "other-file"
        target.touch()
        (self.root / "operation.lock").symlink_to(target)
        with self.assertRaises(OSError):
            with faults.operation_lock(self.root):
                self.fail("Symlink must be rejected")

    def test_no_manifest_overwrite(self):
        self.transaction()
        with self.assertRaisesRegex(RuntimeError, "already exists"):
            self.transaction()

    def test_unsupported_case_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "Unsupported"):
            faults.fault("reverse-block", "1")

    def test_lower_drop_and_shadowing_have_declared_scope(self):
        lower = faults.fault("lower-drop", "3")
        broad = faults.fault("shadowing", "3")
        self.assertEqual(lower["priority"], "100")
        self.assertEqual(lower["tp_dst"], "8080")
        self.assertEqual(broad["priority"], "300")
        self.assertEqual(broad["nw_src"], "192.168.10.0/24")
        self.assertNotIn("tp_dst", broad)

    def stored_live_transaction(self):
        directory = self.root / "faults" / "fault-example"
        directory.mkdir(parents=True)
        transaction = faults.Transaction(self.ovs, directory / "manifest.json", "sw2",
                                         [faults.fault("specific-drop", "1")], "specific-drop")
        transaction.data.update(ingress="1", cookie=faults.FAULT_PREFIX + 1)
        transaction.save()
        return transaction

    def test_recovery_manifest_survives_new_python_process_object(self):
        transaction = self.stored_live_transaction()
        original = self.ovs.snapshot("sw2")
        transaction.apply()
        recovered = faults.load_recovery(self.ovs, transaction.path, self.root)
        recovered.recover()
        self.assertEqual(self.ovs.flows, original)

    def test_tampered_delete_scope_in_manifest_is_rejected(self):
        transaction = self.stored_live_transaction()
        transaction.data["planned"][0]["nw_src"] = "0.0.0.0/0"
        transaction.save()
        with self.assertRaisesRegex(RuntimeError, "unsupported deletion"):
            faults.load_recovery(self.ovs, transaction.path, self.root)
        self.assertEqual(self.ovs.deletes, [])

    def test_setup_cookie_cannot_be_used_for_fault_recovery(self):
        transaction = self.stored_live_transaction()
        transaction.data["cookie"] = 0x4E54495001000001
        transaction.save()
        with self.assertRaisesRegex(RuntimeError, "reserved fault namespace"):
            faults.load_recovery(self.ovs, transaction.path, self.root)

    def test_fault_tool_version_drift_stops_manual_recovery(self):
        transaction = self.stored_live_transaction()
        transaction.data["code_sha256"] = "0" * 64
        transaction.save()
        with self.assertRaisesRegex(RuntimeError, "tool changed"):
            faults.load_recovery(self.ovs, transaction.path, self.root)

    def test_isolated_safety_workflow_has_no_sw2_mutations_and_removes_bridge(self):
        ovs = FakeSwitches()
        original = ovs.snapshot("sw2")
        path, report = faults.self_test(ovs, self.root)
        self.assertEqual(report["status"], "passed")
        self.assertTrue(report["bridge_removed"])
        self.assertEqual(len(report["checks"]), 4)
        self.assertEqual(set(ovs.tables), {"sw2"})
        self.assertEqual(ovs.snapshot("sw2"), original)
        self.assertTrue(ovs.mutations)
        self.assertTrue(all(bridge != "sw2" for _, bridge in ovs.mutations))
        self.assertEqual(json.loads(path.read_text())["formal_validation_run"], False)

    def test_safety_delete_failure_is_recorded_and_cannot_report_success(self):
        ovs = FakeSwitches()
        ovs.delete_failure = True
        with self.assertRaisesRegex(RuntimeError, "Recovery failed"):
            faults.self_test(ovs, self.root)
        report = json.loads((self.root / "report.json").read_text())
        self.assertEqual(report["status"], "failed")
        self.assertTrue(report["bridge_removed"])
        self.assertEqual(set(ovs.tables), {"sw2"})


if __name__ == "__main__":
    unittest.main()
