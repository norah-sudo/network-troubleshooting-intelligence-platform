"""Runner failure/recovery and evidence derivation checks; no live lab calls.

Reuse the committed synthetic OVS, service and capsule fixtures. These tests are
code checks, not entries in the twelve-run live validation matrix.
"""
from contextlib import nullcontext, redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import traffic_filtering_validation as validation
from traffic_filtering_faults import baseline, identity
from test_traffic_filtering_diagnosis import fixture
from test_traffic_filtering_faults import FakeOVS
from test_traffic_filtering_service_fault import FakeBackend


class PinnedBackend(FakeBackend):
    def pinned(self):
        return nullcontext(self)


class ValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = fixture()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.root.chmod(0o700)
        self.ovs = FakeOVS()
        self.backend = PinnedBackend()
        for target in (
            patch.object(validation, "OVS", return_value=self.ovs),
            patch.object(validation, "live_baseline", return_value="1"),
            patch.object(validation.service, "http_lock", side_effect=nullcontext),
            patch.object(validation.service, "Backend", return_value=self.backend),
            patch.object(validation.http, "container_identity", return_value=self.backend.container),
        ):
            target.start()
            self.addCleanup(target.stop)
        self.stamp = {"git_head": "f" * 40, "sha256": {"fixture": "a" * 64}}

    def experiment(self, case="T03"):
        folder = self.root / "validation" / (case + "-fixture")
        folder.mkdir(parents=True, mode=0o700)
        item = validation.Experiment(self.root, self.root, folder, case, 1)
        item.data["source"] = deepcopy(self.stamp)
        return item

    def result(self, case):
        return {"classification": validation.PLAN[case][2],
                "evidence_gate": "rejected" if case in {"T07", "T08"} else "passed",
                "subtype": "shadowing" if case == "T05" else None,
                "evaluation_mode": "historical" if case == "T07" else "controlled" if case == "T08" else "live",
                "reason": "Required raw record is missing" if case == "T07" else
                          "Evidence is stale" if case == "T08" else "fixture"}

    def run_case(self, item, *, collect=None, result=None, stop=None):
        def checkpoint(label):
            item.data[label] = {"synthetic": True}
        with patch.object(validation.service, "verify_sources"), \
             patch.object(validation, "source_stamp", return_value=deepcopy(self.stamp)), \
             patch.object(item, "checkpoint", side_effect=checkpoint), \
             patch.object(item, "collect", side_effect=collect or (lambda: self.root / "capsule.json")), \
             patch.object(item, "evaluate", side_effect=lambda *args: result or self.result(item.case)), \
             redirect_stdout(StringIO()):
            return validation.run(item, stop or validation.StopRequest())

    def test_collection_failure_recovers_only_this_fault_and_keeps_failed_record(self):
        item = self.experiment()
        def fail():
            raise RuntimeError("capture failed")
        self.assertEqual(self.run_case(item, collect=fail), 1)
        self.assertEqual(set(self.ovs.flows), {identity(r) for r in baseline("1")})
        self.assertEqual(self.ovs.deletes, self.ovs.adds)
        self.assertFalse(item.active.exists())
        self.assertEqual(item.data["status"], "failed")
        self.assertEqual(item.data["recovery"], "passed")
        self.assertIn("capture failed", item.data["error"])
        saved, _ = validation.diagnosis.load_capsule(item.path)
        self.assertEqual(saved["status"], "failed")

    def test_mismatched_decision_is_failed_even_when_recovery_passes(self):
        item = self.experiment("T05")
        wrong = self.result("T05")
        wrong["subtype"] = None
        self.assertEqual(self.run_case(item, result=wrong), 1)
        self.assertEqual(item.data["status"], "failed")
        self.assertEqual(item.data["recovery"], "passed")

    def test_failure_after_add_uses_component_rollback_without_double_deleting(self):
        item = self.experiment()
        self.ovs.add_failure = "after"
        self.assertEqual(self.run_case(item), 1)
        self.assertEqual(len(self.ovs.adds), 1)
        self.assertEqual(self.ovs.deletes, self.ovs.adds)
        self.assertFalse(item.active.exists())

    def test_foreign_pointer_blocks_our_cleanup_and_is_never_removed(self):
        item = self.experiment()
        foreign = {"manifest": str(self.root / "faults/foreign/manifest.json")}
        def changed():
            validation.write_json(item.active, foreign)
            raise RuntimeError("another operation changed ownership")
        self.assertEqual(self.run_case(item, collect=changed), 1)
        self.assertEqual(json.loads(item.active.read_text()), foreign)
        self.assertEqual(self.ovs.deletes, [])
        self.assertFalse(item.data["baseline_restored"])

    def test_recovery_failure_is_retained_and_blocks_success(self):
        item = self.experiment()
        self.ovs.delete_failure = True
        self.assertEqual(self.run_case(item), 1)
        self.assertTrue(item.active.exists())
        self.assertEqual(item.transaction.data["status"], "recovery_failed")
        self.assertEqual(item.data["status"], "failed")
        self.assertFalse(item.data["baseline_restored"])

    def test_stop_requested_during_capture_waits_until_capture_returns(self):
        item = self.experiment()
        stop = validation.StopRequest()
        def capture():
            stop.requested(2, None)
            self.assertEqual(self.ovs.deletes, [])
            self.assertTrue(item.active.exists())
            return self.root / "capsule.json"
        self.assertEqual(self.run_case(item, collect=capture, stop=stop), 1)
        self.assertEqual(item.data["status"], "aborted")
        self.assertEqual(item.data["recovery"], "passed")
        self.assertFalse(item.active.exists())

    def test_service_capture_failure_restores_8080_preserves_8081(self):
        item = self.experiment("T06")
        second = deepcopy(self.backend.state["services"]["8081"])
        def fail():
            self.assertIsNone(self.backend.state["services"]["8080"])
            raise RuntimeError("capture interrupted")
        self.assertEqual(self.run_case(item, collect=fail), 1)
        self.assertEqual(self.backend.starts, 1)
        self.assertIsNotNone(self.backend.state["services"]["8080"])
        self.assertEqual(self.backend.state["records"]["8080"], self.backend.state["services"]["8080"])
        self.assertEqual(self.backend.state["services"]["8081"], second)
        self.assertFalse(item.active.exists())

    def test_controls_do_not_create_fault_transactions(self):
        for case in ("T01", "T02"):
            with self.subTest(case=case):
                item = self.experiment(case)
                self.assertEqual(self.run_case(item), 0)
                self.assertIsNone(item.transaction)
                self.assertEqual(item.data["recovery"], "not_needed")
                self.assertEqual(self.ovs.adds, [])
                self.assertEqual(self.backend.signals, [])

    def test_baseline_failure_after_recovery_still_fails_run(self):
        item = self.experiment()
        def checkpoint(label):
            item.data[label] = {"synthetic": True}
            if label == "baseline_after":
                raise RuntimeError("baseline response incorrect")
        with patch.object(validation.service, "verify_sources"), \
             patch.object(validation, "source_stamp", return_value=self.stamp), \
             patch.object(item, "checkpoint", side_effect=checkpoint), \
             patch.object(item, "collect", return_value=self.root / "capsule.json"), \
             patch.object(item, "evaluate", return_value=self.result("T03")), redirect_stdout(StringIO()):
            self.assertEqual(validation.run(item, validation.StopRequest()), 1)
        self.assertEqual(item.data["recovery"], "passed")
        self.assertFalse(item.data["baseline_restored"])

    def test_preflight_failure_does_not_inject_anything(self):
        item = self.experiment()
        with patch.object(validation.service, "verify_sources", side_effect=RuntimeError("drift")):
            self.assertEqual(validation.run(item, validation.StopRequest()), 1)
        self.assertEqual(self.ovs.adds, [])
        self.assertEqual(item.data["status"], "failed")

    def test_source_drift_after_successful_decision_fails_record(self):
        item = self.experiment()
        def checkpoint(label):
            item.data[label] = {"synthetic": True}
        with patch.object(validation.service, "verify_sources"), \
             patch.object(validation, "source_stamp", side_effect=[self.stamp, dict(self.stamp, git_head="e" * 40)]), \
             patch.object(item, "checkpoint", side_effect=checkpoint), \
             patch.object(item, "collect", return_value=self.root / "capsule.json"), \
             patch.object(item, "evaluate", return_value=self.result("T03")), redirect_stdout(StringIO()):
            self.assertEqual(validation.run(item, validation.StopRequest()), 1)
        self.assertEqual(item.data["recovery"], "passed")
        self.assertIn("Source changed", item.data["cleanup_error"])

    def test_baseline_probe_uses_only_fixed_helper_and_rejects_other_selector(self):
        item = self.experiment("T01")
        response = subprocess.CompletedProcess([], 0, "NTIP-HTTP-8080\n\nNTIP_HTTP_STATUS=200\n", "")
        with patch.object(validation.subprocess, "run", return_value=response) as command:
            item.probe("hr1-8080")
            argv = command.call_args.args[0]
            self.assertEqual(argv[-2:], [validation.PROBER, "hr1-8080"])
            self.assertEqual(argv[:7], ["/usr/bin/sudo", "-n", "-H", "-u", "ntip-prober", "--", "/usr/bin/sudo"])
            with self.assertRaisesRegex(RuntimeError, "Unsupported baseline"):
                item.probe("hr1-22")
            self.assertEqual(command.call_count, 1)

    def test_checkpoint_confirms_baseline_and_rejects_unexpected_service_restart(self):
        item = self.experiment("T01")
        def probe(operation):
            blocked = operation == "hr1-8081"
            text = "\nNTIP_HTTP_STATUS=000\n" if blocked else (
                f"NTIP-HTTP-{operation[-4:]}\n\nNTIP_HTTP_STATUS=200\n")
            return {"stdout": text, "stderr": "", "returncode": 28 if blocked else 0, "error": None}
        with patch.object(item, "probe", side_effect=probe) as probes:
            item.checkpoint("baseline_before")
            item.checkpoint("baseline_after")
            self.assertEqual(probes.call_count, 8)
            self.backend.state["services"]["8080"]["pid"] += 5
            self.backend.state["records"]["8080"] = deepcopy(self.backend.state["services"]["8080"])
            with self.assertRaisesRegex(RuntimeError, "Unexpected HTTP service change"):
                item.checkpoint("baseline_after")

    def test_failed_collection_keeps_sealed_capsule_and_releases_operation_lock(self):
        item = self.experiment("T01")
        class FailingCollector:
            def __init__(self, repo, folder, mode, port, isolated):
                self.folder = folder
                self.bundle = {"status": "collecting", "issues": [], "records": []}
            def prepare(self):
                pass
            def collect(self):
                with self_test.assertRaisesRegex(RuntimeError, "operation lock"):
                    with validation.operation_lock(item.root):
                        self_test.fail("Collector did not hold the shared lock")
                raise RuntimeError("fixed evidence channel failed")
            def save(self):
                validation.write_json(self.folder / "capsule.json", self.bundle)
        self_test = self
        with patch.object(validation, "Collector", FailingCollector):
            with self.assertRaisesRegex(RuntimeError, "fixed evidence channel"):
                item.collect()
        path = Path(item.data["capsule"]["path"])
        bundle, actual_hash = validation.diagnosis.load_capsule(path)
        self.assertEqual(bundle["status"], "collection_failed")
        self.assertEqual(bundle["issues"], ["fixed evidence channel failed"])
        self.assertEqual(actual_hash, item.data["capsule"]["sha256"])
        with validation.operation_lock(item.root):
            pass

    def test_source_verification_requires_runner_bytes_to_be_committed(self):
        scripts = self.root / "lab/scripts"
        scripts.mkdir(parents=True)
        runner = Path(validation.__file__).name
        for name in [*validation.PINS, runner]:
            (scripts / name).write_bytes(b"fixture source")
        def committed(repo, *args):
            if args[0] == "rev-parse":
                return b"f" * 40
            return b"changed source" if args[1].endswith(runner) else b"fixture source"
        approved = {name: validation.digest(b"fixture source") for name in validation.PINS}
        with patch.object(validation, "PINS", approved), \
             patch.object(validation, "git", side_effect=committed), \
             patch.object(validation, "trusted_helpers", return_value={}):
            with self.assertRaisesRegex(RuntimeError, "Commit the reviewed source"):
                validation.source_stamp(self.root)

    def source_manifest(self):
        capsule = self.root / "original-capsule.json"
        validation.write_json(capsule, deepcopy(self.bundle))
        validation.seal(capsule)
        path = self.root / "source-manifest.json"
        validation.write_json(path, {"kind": "formal_traffic_filtering_validation",
                              "formal_validation_run": True, "case": "T01", "repeat": 1,
                              "status": "passed", "baseline_restored": True,
                              "source": deepcopy(self.stamp), "capsule": validation.reference(capsule)})
        validation.seal(path)
        return path, capsule

    def test_missing_record_derivation_keeps_original_bytes_and_rejects_for_missing_record(self):
        item = self.experiment("T07")
        source, original = self.source_manifest()
        before = original.read_bytes()
        path, mode, at = item.derive(source)
        bundle, _ = validation.diagnosis.load_capsule(path)
        result = validation.diagnosis.evaluate(bundle, mode=mode, evaluated_at=at)
        self.assertTrue(validation.decision_matches("T07", result), result)
        self.assertEqual(original.read_bytes(), before)
        self.assertEqual(len(bundle["records"]), len(self.bundle["records"]) - 1)
        self.assertEqual(bundle["attempts"], self.bundle["attempts"])

    def test_stale_derivation_keeps_capsule_bytes_and_declares_controlled_clock(self):
        item = self.experiment("T08")
        source, original = self.source_manifest()
        path, mode, at = item.derive(source)
        self.assertEqual(path.read_bytes(), original.read_bytes())
        bundle, _ = validation.diagnosis.load_capsule(path)
        result = validation.diagnosis.evaluate(bundle, mode=mode, evaluated_at=at)
        self.assertTrue(validation.decision_matches("T08", result), result)
        self.assertEqual(item.data["derivation"]["mode"], "controlled")

    def test_failed_or_changed_original_cannot_supply_gate_cases(self):
        source, original = self.source_manifest()
        original.write_bytes(original.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            self.experiment("T07").derive(source)

    def test_gate_case_requires_reason_for_the_intended_failure(self):
        for case in ("T07", "T08"):
            result = self.result(case)
            result["reason"] = "Different unsupported input"
            self.assertFalse(validation.decision_matches(case, result))

    def test_matrix_keeps_twelve_slots_and_shadowing_requirement(self):
        self.assertEqual(sum(row[0] for row in validation.PLAN.values()), 12)
        wrong = self.result("T05")
        wrong["subtype"] = None
        self.assertFalse(validation.decision_matches("T05", wrong))
        self.assertFalse(validation.decision_matches("T03", self.result("T05")))

    def test_validation_lock_rejects_second_runner(self):
        with validation.validation_lock(self.root):
            with self.assertRaisesRegex(RuntimeError, "Another validation"):
                with validation.validation_lock(self.root):
                    self.fail("Second runner obtained the same lock")


if __name__ == "__main__":
    unittest.main()
