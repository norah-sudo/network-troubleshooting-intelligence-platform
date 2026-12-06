#!/usr/bin/env python3
"""One recorded v3 validation case, using the existing approved components.

Run as the lab operator after sudo -v. Commit this runner before a live run.
Ctrl-C/TERM/HUP request a stop at the next safe phase boundary; an in-progress
bounded collection finishes before fault recovery. SIGKILL still needs the
existing fault tool's --recover command, printed when a fault is registered.
T07/T08 derive evidence from a passed formal T01 manifest without editing it.
"""
import argparse
from contextlib import contextmanager, nullcontext
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import uuid

import prepare_traffic_filtering_http as http
from prepare_traffic_filtering_tools import HOSTS, IMAGE_ID, IMAGE_REF, expected_packages
import traffic_filtering_diagnosis as diagnosis
import traffic_filtering_service_fault as service
from traffic_filtering_collector import (
    Collector, POLICY_SHA256, PROBER, digest, git, parse_http, trusted_helpers, utc_now,
)
from traffic_filtering_faults import (
    FAULT_PREFIX, OVS, STATE, Transaction, assert_preserved, fault,
    live_baseline, operation_lock, require, write_json,
)

# repetitions, target port, expected classification, optional injected fault
PLAN = {
    "T01": (1, 8080, "allowed_expected", None),
    "T02": (1, 8081, "expected_policy_block", None),
    "T03": (3, 8080, "unintended_block", "specific-drop"),
    "T04": (1, 8080, "allowed_expected", "lower-drop"),
    "T05": (3, 8080, "unintended_block", "shadowing"),
    "T06": (1, 8080, "service_unavailable", "service"),
    "T07": (1, 8080, "insufficient_evidence", None),
    "T08": (1, 8080, "insufficient_evidence", None),
}
PINS = dict(service.PINS, **{
    "traffic_filtering_collector.py":
        "48225c1ff308f86c9c51630a7992c2d1d7b9b48baf033deb91ce538f6af63f4f",
    "traffic_filtering_rules.py":
        "fadc45253a67eab6c6c94cf8d57a4bae1cfa2aba3b4c9ad12632fc28c713158a",
    "traffic_filtering_diagnosis.py":
        "8caf65077de16ec93011e920459ae9bb0b2d5706ba1aeeace50e7be62b339def",
    "traffic_filtering_service_fault.py":
        "b709378c1b4dc7853b238884c2b68596512ac37f0b579a50f0fbafc1b3635a32",
})


def private_directory(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    require(not path.is_symlink() and info.st_uid == os.geteuid()
            and not info.st_mode & 0o077, "State directory is not private")


def seal(path):
    path.with_suffix(".sha256").write_text(f"{digest(path.read_bytes())}  {path.name}\n")


def reference(path):
    return {"path": str(path.resolve()), "sha256": digest(path.read_bytes())}


def source_stamp(repo):
    hashes = {}
    for name, wanted in dict(PINS, **{Path(__file__).name: None}).items():
        relative = "lab/scripts/" + name
        raw = (repo / relative).read_bytes()
        actual = digest(raw)
        require(wanted is None or actual == wanted, f"Approved source differs: {name}")
        require(raw == git(repo, "show", "HEAD:" + relative),
                f"Commit the reviewed source before validation: {name}")
        hashes[name] = actual
    return {"git_head": git(repo, "rev-parse", "HEAD").decode().strip(),
            "sha256": hashes, "policy_sha256": POLICY_SHA256,
            "helpers": trusted_helpers(repo), "python": sys.version}


@contextmanager
def validation_lock(root):
    private_directory(root)
    fd = os.open(root / "validation.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a") as stream:
        require(os.fstat(stream.fileno()).st_uid == os.geteuid(), "Validation lock owner differs")
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Another validation case is running")
        yield


class StopRequest:
    """Defer catchable signals until the current bounded phase is quiescent."""
    def __init__(self):
        self.number = None

    def requested(self, number, frame):
        self.number = self.number or number

    def check(self):
        if self.number is not None:
            raise InterruptedError(f"Operator requested stop (signal {self.number})")

    @contextmanager
    def handling(self):
        old = {n: signal.getsignal(n) for n in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
        try:
            for n in old:
                signal.signal(n, self.requested)
            yield
        finally:
            for n, handler in old.items():
                signal.signal(n, handler)


class Experiment:
    def __init__(self, repo, root, folder, case, repeat):
        self.repo, self.root, self.folder, self.case = repo, root, folder, case
        self.path = folder / "manifest.json"
        self.ovs, self.transaction, self.backend = OVS(), None, None
        self.active = root / "faults/active.json"
        self.data = {"schema_version": 1, "kind": "formal_traffic_filtering_validation",
                     "formal_validation_run": True, "plan": "v3-12-runs",
                     "run_id": folder.name, "case": case, "repeat": repeat,
                     "expected": PLAN[case][2], "started_at": utc_now(),
                     "status": "running", "recovery": "not_needed",
                     "isolation": {"operator_confirmed": True,
                                   "automatic_isolation_proven": False},
                     "probe_records": []}
        self.save()

    def save(self):
        self.data["ovs_commands"] = self.ovs.commands
        write_json(self.path, self.data)

    def probe(self, operation):
        require(operation in {"hr1-8080", "hr1-8081", "hr2-8080", "hr2-8081"},
                "Unsupported baseline probe")
        argv = ["/usr/bin/sudo", "-n", "-H", "-u", "ntip-prober", "--",
                "/usr/bin/sudo", "-n", PROBER, operation]
        record = {"argv": argv, "operation": operation, "started_at": utc_now(),
                  "started_ns": time.monotonic_ns(), "stdout": "", "stderr": "",
                  "returncode": None, "error": "incomplete"}
        self.data["probe_records"].append(record)
        self.save()
        try:
            result = subprocess.run(argv, capture_output=True, text=True, timeout=8,
                                    env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
            record.update(stdout=result.stdout, stderr=result.stderr,
                          returncode=result.returncode, error=None)
            return record
        finally:
            record.update(ended_at=utc_now(), ended_ns=time.monotonic_ns())
            self.save()

    def checkpoint(self, label):
        with operation_lock(self.root), service.http_lock():
            require(not self.active.exists(), "An active fault needs recovery first")
            ingress = live_baseline(self.ovs)
            backend = service.Backend(self.ovs, http.container_identity())
            with backend.pinned():
                services = backend.inspect()
            for port in ("8080", "8081"):
                require(services["services"][port] is not None
                        and services["records"][port] == services["services"][port]
                        and services["contents"][port] == f"NTIP-HTTP-{port}\n",
                        "HTTP service identity/content needs preparation")
            checkpoint = {"ingress": ingress, "services": services,
                          "context": self.ovs.context("sw2"), "flows": self.ovs.snapshot("sw2")}
            self.data[label] = checkpoint
            self.save()
            for operation in ("hr2-8080", "hr2-8081", "hr1-8080", "hr1-8081"):
                record = self.probe(operation)
                parsed = parse_http(record, int(operation[-4:]))
                if operation == "hr1-8081":
                    require(parsed["channel_valid"] and parsed["status"] == 0
                            and record["returncode"] == 28, "Expected intentional 8081 timeout")
                else:
                    require(parsed["success"], f"Baseline HTTP failed: {operation}")
            after = self.ovs.snapshot("sw2")
            assert_preserved(checkpoint["flows"], after)
            require(self.ovs.context("sw2") == checkpoint["context"], "Baseline context changed")
            with backend.pinned():
                require(backend.inspect() == services, "Service changed during baseline check")
            checkpoint["verified_at"] = utc_now()
            if label == "baseline_after":
                before = self.data["baseline_before"]
                require(before["context"] == checkpoint["context"], "OVS context changed across case")
                assert_preserved(before["flows"], after)
                service.assert_control(before["services"], services)
                if self.case != "T06":
                    require(before["services"] == services, "Unexpected HTTP service change")
            self.save()

    def inject(self):
        kind = PLAN[self.case][3]
        if kind is None:
            return
        with operation_lock(self.root), service.http_lock():
            require(not self.active.exists(), "An earlier fault needs recovery")
            ingress = live_baseline(self.ovs)
            parent = self.root / "faults"
            private_directory(parent)
            folder = parent / ("validation-" + uuid.uuid4().hex[:12])
            folder.mkdir(mode=0o700)
            path = folder / "manifest.json"
            if kind == "service":
                self.backend = service.Backend(self.ovs, http.container_identity())
                with self.backend.pinned():
                    self.transaction = service.ServiceFault(self.backend, path)
            else:
                cookie = FAULT_PREFIX + 1 + uuid.uuid4().int % 0xFFFFFF
                self.transaction = Transaction(self.ovs, path, "sw2", [fault(kind, ingress, cookie)], case=kind)
                self.transaction.data.update(ingress=ingress, cookie=cookie, policy_sha256=POLICY_SHA256)
            self.transaction.data.update(parent_validation_run_id=self.folder.name,
                                         git_head=self.data["source"]["git_head"])
            self.transaction.save()
            self.data.update(fault_manifest=str(path), recovery="pending")
            self.save()
            write_json(self.active, {"manifest": str(path)})
            tool = "traffic_filtering_service_fault.py" if kind == "service" else "traffic_filtering_faults.py"
            print("RECOVERY IF INTERRUPTED: python3 lab/scripts/" + tool + " --recover " + str(path), flush=True)
            with self.backend.pinned() if self.backend else nullcontext():
                self.transaction.stop() if self.backend else self.transaction.apply()

    def recover(self):
        if self.transaction is None:
            return
        with operation_lock(self.root), service.http_lock():
            require(self.active.exists() and json.loads(self.active.read_text())
                    == {"manifest": str(self.transaction.path)},
                    "Active pointer differs; do not recover another experiment")
            require(self.transaction.data["parent_validation_run_id"] == self.folder.name,
                    "Fault ownership differs")
            require(self.transaction.data["status"] != "recovery_failed",
                    "Component recovery failed; stop for manual review")
            if self.transaction.data["status"] != "recovered":
                try:
                    with self.backend.pinned() if self.backend else nullcontext():
                        self.transaction.recover()
                except BaseException as error:
                    self.transaction.data.update(status="recovery_failed", recovery_error=str(error))
                    self.transaction.save()
                    raise
            require(self.transaction.data["status"] == "recovered", "Recovery was not verified")
            self.data["fault_record"] = reference(self.transaction.path)
            self.active.unlink()
            self.data["recovery"] = "passed"
            self.save()

    def collect(self):
        parent = self.root / "runs"
        private_directory(parent)
        folder = parent / ("tf-collect-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                           + "-" + uuid.uuid4().hex[:12])
        folder.mkdir(mode=0o700)
        path = folder / "capsule.json"
        self.data["capsule_path"] = str(path)
        self.save()
        with operation_lock(self.root):
            require((not self.active.exists()) if self.transaction is None else
                    self.active.exists() and json.loads(self.active.read_text())
                    == {"manifest": str(self.transaction.path)},
                    "Active-fault pointer changed before collection")
            collector = Collector(self.repo, folder, "collect", PLAN[self.case][1], True)
            try:
                collector.prepare()
                collector.collect()
                collector.bundle["status"] = "evidence_collected"
            except BaseException as error:
                collector.bundle["status"] = "collection_failed"
                collector.bundle["issues"].append(str(error) or type(error).__name__)
                raise
            finally:
                collector.bundle.update(ended_utc=utc_now(), ended_ns=time.monotonic_ns())
                collector.save()
                seal(path)
                self.data["capsule"] = reference(path)
                self.save()
        return path

    def evaluate(self, path, mode="live", at=None):
        bundle, source_hash = diagnosis.load_capsule(path)
        kwargs = {"mode": mode, "evaluated_at": at}
        if mode == "live":
            kwargs.update(current_runtime=diagnosis.read_current_runtime(),
                          current_helpers=trusted_helpers(self.repo))
        result = diagnosis.evaluate(bundle, **kwargs)
        report = self.folder / "diagnosis.json"
        require(not report.exists(), "Diagnosis report already exists")
        write_json(report, {"schema_version": 1, "created_at": utc_now(),
                           "source_path": str(path), "source_sha256": source_hash,
                           "code": {name: self.data["source"]["sha256"][name]
                                    for name in ("traffic_filtering_diagnosis.py", "traffic_filtering_rules.py")},
                           "result": result})
        self.data.update(diagnosis=reference(report), result=result)
        self.save()
        return result

    def derive(self, source):
        manifest, source_hash = diagnosis.load_capsule(source)
        require(manifest.get("kind") == "formal_traffic_filtering_validation"
                and manifest.get("formal_validation_run") is True
                and manifest.get("case") == "T01" and manifest.get("repeat") == 1
                and manifest.get("status") == "passed" and manifest.get("baseline_restored") is True,
                "Source must be a passed formal T01 manifest")
        require(manifest["source"]["sha256"] == self.data["source"]["sha256"],
                "Source T01 was recorded with different code")
        path = Path(manifest["capsule"]["path"])
        bundle, capsule_hash = diagnosis.load_capsule(path)
        require(capsule_hash == manifest["capsule"]["sha256"] and bundle["port"] == 8080,
                "T01 source capsule differs")
        original = path.read_bytes()
        check = diagnosis.evaluate(bundle, mode="historical", evaluated_at=bundle["ended_utc"])
        require(check["evidence_gate"] == "passed" and check["classification"] == "allowed_expected",
                "Original T01 evidence does not pass a historical recheck")
        derived = self.folder / "derived-capsule.json"
        provenance = {"source_manifest": {"path": str(source), "sha256": source_hash},
                      "source_capsule": reference(path), "original_recheck": check}
        if self.case == "T07":
            changed = deepcopy(bundle)
            missing = changed["attempts"][0]["before"]["flows"]
            changed["records"] = [r for r in changed["records"] if r["id"] != missing]
            require(len(changed["records"]) == len(bundle["records"]) - 1, "Missing-record derivation failed")
            write_json(derived, changed)
            provenance.update(operation="remove_one_required_raw_record", removed_record_id=missing)
            mode, at = "historical", bundle["ended_utc"]
        else:
            with derived.open("xb") as stream:
                stream.write(original)
            mode = "controlled"
            at = (datetime.fromisoformat(bundle["ended_utc"]) + timedelta(seconds=121)).isoformat()
            provenance.update(operation="identical_bytes_with_declared_later_clock")
        seal(derived)
        require(path.read_bytes() == original, "Original capsule changed during derivation")
        self.data.update(derivation=dict(provenance, mode=mode, evaluation_time=at),
                         capsule=reference(derived))
        self.save()
        return derived, mode, at


def decision_matches(case, result):
    gate = "rejected" if case in {"T07", "T08"} else "passed"
    subtype = "shadowing" if case == "T05" else None
    expected_mode = "historical" if case == "T07" else "controlled" if case == "T08" else "live"
    return (result["classification"] == PLAN[case][2] and result["evidence_gate"] == gate
            and result.get("subtype") == subtype and result["evaluation_mode"] == expected_mode
            and (case != "T07" or "Required raw record is missing" in result["reason"])
            and (case != "T08" or "Evidence is stale" in result["reason"]))


def run(experiment, stop, source=None):
    data = experiment.data
    try:
        service.verify_sources(experiment.repo)
        data["verified_environment"] = {"image_id": IMAGE_ID, "image_ref": IMAGE_REF,
                                        "packages": {host: expected_packages(host) for host in HOSTS},
                                        "verification": "Exact image and package checks passed; no install requested"}
        data["source"] = source_stamp(experiment.repo)
        experiment.save()
        stop.check()
        experiment.checkpoint("baseline_before")
        stop.check()
        experiment.inject()
        stop.check()
        if experiment.case in {"T07", "T08"}:
            path, mode, at = experiment.derive(source)
        else:
            path, mode, at = experiment.collect(), "live", None
        stop.check()
        result = experiment.evaluate(path, mode, at)
        stop.check()
        require(decision_matches(experiment.case, result), "Decision differs from the case's acceptance criteria")
        data["decision_matched"] = True
    except (Exception, KeyboardInterrupt) as error:
        data.update(status="aborted" if isinstance(error, (InterruptedError, KeyboardInterrupt)) else "failed",
                    error=str(error) or type(error).__name__)
    finally:
        try:
            experiment.recover()
            if "baseline_before" in data:
                experiment.checkpoint("baseline_after")
                require(source_stamp(experiment.repo) == data["source"], "Source changed during the case")
                data["baseline_restored"] = True
        except (Exception, KeyboardInterrupt) as error:
            data.update(status="failed", cleanup_error=str(error) or type(error).__name__,
                        baseline_restored=False)
        if data["status"] == "running":
            if stop.number is not None:
                data.update(status="aborted", error=f"Operator requested stop (signal {stop.number})")
            else:
                data["status"] = "passed"
        data["ended_at"] = utc_now()
        experiment.save()
        seal(experiment.path)
    return 0 if data["status"] == "passed" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=PLAN, required=True)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--source", type=Path, help="Passed formal T01 manifest, only for T07/T08")
    parser.add_argument("--isolated", action="store_true")
    args = parser.parse_args()
    if os.geteuid() == 0 or not args.isolated:
        parser.error("Run as the lab operator with --isolated after sudo -v")
    if not 1 <= args.repeat <= PLAN[args.case][0]:
        parser.error("Repeat is outside the approved v3 plan")
    if (args.case in {"T07", "T08"}) != (args.source is not None):
        parser.error("T07/T08 require --source; other cases do not accept it")
    os.umask(0o077)
    with validation_lock(STATE):
        parent = STATE / "validation"
        private_directory(parent)
        folder = parent / (args.case + "-r" + str(args.repeat) + "-"
                           + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                           + "-" + uuid.uuid4().hex[:12])
        folder.mkdir(mode=0o700)
        experiment = Experiment(Path(__file__).resolve().parents[2], STATE, folder, args.case, args.repeat)
        print("MANIFEST:", experiment.path, flush=True)
        stop = StopRequest()
        with stop.handling():
            code = run(experiment, stop, args.source.resolve() if args.source else None)
        data, result = experiment.data, experiment.data.get("result", {})
        print("CASE:", args.case, "REPEAT:", args.repeat, "STATUS:", data["status"])
        print("EXPECTED:", data["expected"], "ACTUAL:", result.get("classification", "not_evaluated"))
        print("MODE:", result.get("evaluation_mode", "not_evaluated"),
              "GATE:", result.get("evidence_gate", "not_evaluated"))
        if result.get("subtype"):
            print("SUBTYPE:", result["subtype"])
        if "successes" in result:
            print("REMOTE SUCCESSES:", result["successes"], "of 3")
        print("FAULT RECOVERY:", data["recovery"], "BASELINE VERIFIED:", data.get("baseline_restored", False))
        for key in ("error", "cleanup_error"):
            if key in data:
                print(key.upper() + ":", data[key])
        print("MANIFEST:", experiment.path)
        return code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print("STOP:", error, file=sys.stderr)
        sys.exit(1)
