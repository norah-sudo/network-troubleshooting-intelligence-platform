#!/usr/bin/env python3
"""Operator-only OpenFlow fault transactions; never run as root.

--self-test uses a new bridge with no attached data ports. --apply intentionally
leaves one declared fault active until --recover. Collection is a separate action.
All mutations use the collector's operation lock; no HTTP requests are generated.
"""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import uuid

from traffic_filtering_collector import (
    POLICY_SHA256, canonical, git, parse_flows, trusted_helpers, utc_now,
)

COLLECTOR_SHA256 = "48225c1ff308f86c9c51630a7992c2d1d7b9b48baf033deb91ce538f6af63f4f"
CASES = {"specific-drop": 300, "lower-drop": 100, "shadowing": 300}
FAULT_PREFIX = 0x4E54495002000000
STATE = Path.home() / ".local/state/ntip/traffic-filtering"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def write_json(path, value):
    """Persist intent before a mutation; replace one private record atomically."""
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        temporary.unlink(missing_ok=True)


@contextmanager
def operation_lock(root):
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd = os.open(root / "operation.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a") as lock:
        require(os.fstat(lock.fileno()).st_uid == os.geteuid(), "Lock owner differs")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Another collection or mutation holds the operation lock")
        yield


def rule(cookie, priority, ingress, port=None, broad=False, action="drop"):
    value = {"cookie": hex(cookie), "table": "0", "priority": str(priority),
             "protocol": ["tcp"], "in_port": str(ingress), "dl_vlan": "10",
             "nw_src": "192.168.10.0/24" if broad else "192.168.10.11",
             "nw_dst": "192.168.10.12", "actions": action}
    if port is not None:
        value["tp_dst"] = str(port)
    return value


def baseline(ingress):
    return [
        {"cookie": "0x0", "table": "0", "priority": "0", "protocol": [],
         "actions": "NORMAL"},
        rule(0x4E54495001000001, 200, ingress, 8080, action="NORMAL"),
        rule(0x4E54495001000002, 200, ingress, 8081),
    ]


def fault(case, ingress, cookie=FAULT_PREFIX + 1):
    require(case in CASES, "Unsupported fault case")
    return rule(cookie, CASES[case], ingress,
                None if case == "shadowing" else 8080, broad=case == "shadowing")


def identity(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def slot(value):
    """Cookie and actions do not protect an existing identical OpenFlow slot."""
    return canonical({key: item for key, item in value.items()
                      if key not in {"cookie", "actions"}})


def encode(value, delete=False):
    result = ["cookie=" + value["cookie"] + ("/0xffffffffffffffff" if delete else "")]
    result += [f"{key}={value[key]}" for key in ("table", "priority")]
    result += value["protocol"]
    result += [f"{key}={value[key]}" for key in sorted(value)
               if key not in {"cookie", "table", "priority", "protocol", "actions"}]
    if not delete:
        result.append("actions=" + value["actions"])
    return ",".join(result)


def assert_preserved(before, after, additional=()):
    expected = set(before) | {identity(item) for item in additional}
    require(set(after) == expected, "Flow definitions changed; stop for manual review")
    for key, old in before.items():
        new = after[key]
        require(new["definition"] == old["definition"], "An existing rule changed")
        require(new["n_packets"] >= old["n_packets"] and new["n_bytes"] >= old["n_bytes"],
                "An existing flow counter reset")
        # Each duration is sampled within its command's monotonic interval.
        low = max(old["origin_low_ns"], new["origin_low_ns"])
        high = min(old["origin_high_ns"], new["origin_high_ns"])
        require(low <= high, "An existing flow may have been re-created")


class OVS:
    def __init__(self):
        self.commands = []

    def command(self, binary, *args):
        argv = ["/usr/bin/sudo", "-n", "--", "/usr/bin/" + binary, "--timeout=5", *args]
        record = {"argv": argv, "started_at": utc_now(), "started_ns": time.monotonic_ns()}
        self.commands.append(record)
        try:
            result = subprocess.run(argv, capture_output=True, text=True, timeout=8,
                                    env={"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                                         "HOME": str(Path.home())})
            record.update(returncode=result.returncode, stdout=result.stdout, stderr=result.stderr)
            require(result.returncode == 0, result.stderr.strip() or "OVS command failed")
            return result.stdout, record
        except BaseException as error:
            record["error"] = str(error)
            raise
        finally:
            record["ended_ns"] = time.monotonic_ns()
            record["ended_at"] = utc_now()

    def vsctl(self, *args):
        return self.command("ovs-vsctl", *args)[0].strip()

    def ofctl(self, *args):
        return self.command("ovs-ofctl", "-O", "OpenFlow13", *args)

    def runtime(self):
        pid = int(Path("/run/openvswitch/ovs-vswitchd.pid").read_text().strip())
        data = Path(f"/proc/{pid}/stat").read_text()
        require(data.split("(", 1)[1].rsplit(")", 1)[0] == "ovs-vswitchd", "Wrong OVS process")
        return {"boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                "pid": pid, "start_ticks": int(data.rsplit(")", 1)[1].split()[19])}

    def context(self, bridge):
        require(self.vsctl("get", "Open_vSwitch", ".", "manager_options") == "[]",
                "OVS manager is configured; review required")
        require(self.vsctl("get", "Bridge", bridge, "controller") == "[]",
                "An OpenFlow controller is configured; review required")
        values = {}
        for columns, table, names in (
            ("_uuid,name,controller,fail_mode,protocols", "Bridge", [bridge]),
            ("_uuid,name,vlan_mode,tag,trunks,interfaces", "Port",
             ["sw2p1", "sw2p2", "sw2p3", "sw2p4"] if bridge == "sw2" else [bridge]),
            ("_uuid,name,ofport,error", "Interface",
             ["sw2p1", "sw2p2", "sw2p3", "sw2p4"] if bridge == "sw2" else [bridge]),
        ):
            output = json.loads(self.vsctl("--format=json", "--columns=" + columns,
                                          "list", table, *names))
            output["data"].sort(key=canonical)
            values[table] = output
        values["runtime"] = self.runtime()
        return values

    def snapshot(self, bridge):
        raw, timing = self.ofctl("--read-only", "--no-names", "dump-flows", bridge)
        found = parse_flows(raw)
        normalized = {}
        for entry in found.values():
            if entry["definition"].get("in_port") in {"65534", "4294967294"}:
                entry["definition"]["in_port"] = "LOCAL"
            age = round(entry["duration_s"] * 1e9)
            entry["origin_low_ns"] = timing["started_ns"] - age - 20_000_000
            entry["origin_high_ns"] = timing["ended_ns"] - age + 20_000_000
            key = identity(entry["definition"])
            require(key not in normalized, "Duplicate normalized flow identity")
            normalized[key] = entry
        return normalized

    def add(self, bridge, value):
        self.ofctl("add-flow", bridge, encode(value))

    def delete(self, bridge, value):
        self.ofctl("--strict", "del-flows", bridge, encode(value, delete=True))


class Transaction:
    """One journal per attempt; intent is written even if an add command times out."""
    def __init__(self, ovs, path, bridge, planned, case="safety-test"):
        self.ovs, self.path = ovs, path
        require(not path.exists(), "Manifest already exists")
        before = ovs.snapshot(bridge)
        cookies = {item["definition"]["cookie"] for item in before.values()}
        slots = {slot(item["definition"]) for item in before.values()}
        for value in planned:
            require(value["cookie"] not in cookies, "Cookie collision; no changes made")
            require(slot(value) not in slots, "Match/priority collision; no changes made")
            cookies.add(value["cookie"])
            slots.add(slot(value))
        self.data = {"schema_version": 1, "case": case, "bridge": bridge,
                     "context": ovs.context(bridge), "before": before, "planned": planned,
                     "intents": [], "status": "prepared", "created_at": utc_now(),
                     "code_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
        self.save()

    def save(self):
        self.data["commands"] = self.ovs.commands
        write_json(self.path, self.data)

    def recover(self):
        bridge = self.data["bridge"]
        require(self.ovs.context(bridge) == self.data["context"], "OVS/port context changed")
        present = self.ovs.snapshot(bridge)
        targets = [item for item in self.data["intents"] if identity(item) in present]
        assert_preserved(self.data["before"], present, targets)
        self.data["status"] = "recovering"
        self.save()
        for value in reversed(targets):
            # Re-read before every delete: no broad cookie-only or empty selector.
            current = self.ovs.snapshot(bridge)
            remaining = [item for item in targets if identity(item) in current]
            assert_preserved(self.data["before"], current, remaining)
            self.ovs.delete(bridge, value)
        after = self.ovs.snapshot(bridge)
        assert_preserved(self.data["before"], after)
        require(self.ovs.context(bridge) == self.data["context"], "Context changed during recovery")
        self.data.update(status="recovered", after=after, recovered_at=utc_now())
        self.save()

    def apply(self, fail_after=None):
        try:
            for number, value in enumerate(self.data["planned"], 1):
                require(self.ovs.context(self.data["bridge"]) == self.data["context"],
                        "OVS/port context changed")
                current = self.ovs.snapshot(self.data["bridge"])
                assert_preserved(self.data["before"], current, self.data["intents"])
                self.data["intents"].append(value)
                self.data["status"] = "applying"
                self.save()
                self.ovs.add(self.data["bridge"], value)
                assert_preserved(self.data["before"], self.ovs.snapshot(self.data["bridge"]),
                                 self.data["intents"])
                if number == fail_after:
                    raise RuntimeError("Deliberate failure after first applied rule")
            self.data["status"] = "active"
            self.save()
        except BaseException as error:
            self.data["apply_error"] = str(error)
            try:
                self.recover()
            except BaseException as cleanup_error:
                self.data.update(status="recovery_failed", recovery_error=str(cleanup_error))
                self.save()
                raise RuntimeError(f"Recovery failed; retain manifest {self.path}") from cleanup_error
            raise


def check_sources(repo):
    require(hashlib.sha256((repo / "lab/scripts/traffic_filtering_collector.py").read_bytes()).hexdigest()
            == COLLECTOR_SHA256, "Collector version differs")
    policy = (repo / "lab/configs/traffic_filtering_policy.json").read_bytes()
    require(hashlib.sha256(policy).hexdigest() == POLICY_SHA256, "Policy differs")
    require(policy == git(repo, "show", "HEAD:lab/configs/traffic_filtering_policy.json"),
            "Policy differs from committed source")
    trusted_helpers(repo)


def live_baseline(ovs):
    context = ovs.context("sw2")
    require(ovs.vsctl("port-to-br", "sw2p1") == "sw2", "Wrong ingress bridge")
    ingress = ovs.vsctl("get", "Interface", "sw2p1", "ofport")
    require(ingress.isascii() and ingress.isdecimal() and 0 < int(ingress) < 65280,
            "Invalid ingress OpenFlow port")
    ports = {dict(zip(context["Port"]["headings"], row))["name"]:
             dict(zip(context["Port"]["headings"], row)) for row in context["Port"]["data"]}
    for name, mode, tag, trunks in (("sw2p1", "trunk", ["set", []], ["set", [10, 20]]),
                                    ("sw2p2", "access", 10, ["set", []]),
                                    ("sw2p3", "access", 20, ["set", []]),
                                    ("sw2p4", "trunk", ["set", []], ["set", [10, 20]])):
        require(name in ports and all(ports[name][key] == value for key, value in
                (("vlan_mode", mode), ("tag", tag), ("trunks", trunks))),
                "SW2 VLAN context differs from the approved lab")
    interfaces = [dict(zip(context["Interface"]["headings"], row))
                  for row in context["Interface"]["data"]]
    require(len(interfaces) == 4 and all(type(item["ofport"]) is int
            and 0 < item["ofport"] < 65280 and item["error"] == ["set", []]
            for item in interfaces), "SW2 interface is unavailable")
    require(len({item["ofport"] for item in interfaces}) == 4, "Duplicate OpenFlow port")
    current = ovs.snapshot("sw2")
    require(set(current) == {identity(item) for item in baseline(ingress)},
            "Expected exactly the three approved baseline flows")
    require(ovs.context("sw2") == context, "Context changed during preflight")
    return ingress


def self_test(ovs, folder):
    """Real forced failures; no ports or packets are connected to the new bridge."""
    name, token = "ntiptf" + uuid.uuid4().hex[:8], uuid.uuid4().hex
    report = {"kind": "isolated_cleanup_safety_test", "formal_validation_run": False,
              "bridge": name, "started_at": utc_now(), "checks": [], "status": "running"}
    report_path = folder / "report.json"
    report["ownership_token"] = token
    write_json(report_path, report)
    created = False
    try:
        main_context, main_flows = ovs.context("sw2"), ovs.snapshot("sw2")
        report.update(sw2_context_before=main_context, sw2_flows_before=main_flows)
        write_json(report_path, report)
        ovs.vsctl("--", "add-br", name, "--", "set", "Bridge", name,
                  "protocols=OpenFlow13", "external_ids:ntip-selftest=" + token)
        created = True
        require(ovs.vsctl("list-ports", name) == "", "Temporary bridge has data ports")
        # A marker represents an unrelated flow that rollback must preserve.
        foreign = rule(0xABCDEF, 50, "LOCAL", 9999, action="NORMAL")
        ovs.add(name, foreign)
        original = ovs.snapshot(name)
        require(set(original) == {identity(baseline("LOCAL")[0]), identity(foreign)},
                "Unexpected temporary-bridge initial flows")
        setup_rules = baseline("LOCAL")[1:]
        setup = Transaction(ovs, folder / "partial-baseline.json", name, setup_rules)
        try:
            setup.apply(fail_after=1)
        except RuntimeError as error:
            require(str(error) == "Deliberate failure after first applied rule", str(error))
        else:
            raise RuntimeError("Expected setup failure did not occur")
        assert_preserved(original, ovs.snapshot(name))
        report["checks"].append("Partial baseline rollback preserved NORMAL and unrelated marker")

        good = Transaction(ovs, folder / "complete-baseline.json", name, setup_rules)
        good.apply()
        prepared = ovs.snapshot(name)
        trial = Transaction(ovs, folder / "partial-fault.json", name,
                            [fault("specific-drop", "LOCAL"),
                             rule(FAULT_PREFIX + 2, 100, "LOCAL", 8080)])
        try:
            trial.apply(fail_after=1)
        except RuntimeError as error:
            require(str(error) == "Deliberate failure after first applied rule", str(error))
        else:
            raise RuntimeError("Expected fault failure did not occur")
        assert_preserved(prepared, ovs.snapshot(name))
        report["checks"].append("Partial fault rollback preserved both baseline rules and other flows")
        good.recover()
        assert_preserved(original, ovs.snapshot(name))
        report["checks"].append("Exact-cookie strict recovery removed only its two setup rules")
        require(ovs.context("sw2") == main_context, "SW2 context changed during safety test")
        assert_preserved(main_flows, ovs.snapshot("sw2"))
        report["checks"].append("SW2 definitions, flow continuity and context preserved")
        report["status"] = "passed"
    except BaseException as error:
        report.update(status="failed", error=str(error))
        raise
    finally:
        if created:
            try:
                require(ovs.vsctl("get", "Bridge", name, "external_ids:ntip-selftest").strip('"')
                        == token and ovs.vsctl("list-ports", name) == "",
                        "Temporary bridge ownership/ports changed; do not delete it")
                ovs.vsctl("del-br", name)
                report["bridge_removed"] = True
            except BaseException as error:
                report.update(status="failed", bridge_removed=False, cleanup_error=str(error))
        report.update(commands=ovs.commands, ended_at=utc_now())
        write_json(report_path, report)
    require(report["status"] == "passed", "Safety test failed; inspect its report")
    return report_path, report


def load_recovery(ovs, path, root):
    require(path.parent.parent == root / "faults", "Manifest is outside the private fault directory")
    require(not path.is_symlink() and path.is_file(), "Invalid manifest path")
    data = json.loads(path.read_text())
    require(data.get("schema_version") == 1 and data.get("bridge") == "sw2"
            and data.get("case") in CASES, "Unsupported live-fault manifest")
    require(data.get("code_sha256") == hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "Fault tool changed; review recovery with its original version")
    ingress = data.get("ingress")
    cookie = data.get("cookie")
    require(type(cookie) is int and FAULT_PREFIX < cookie <= FAULT_PREFIX + 0xFFFFFF,
            "Manifest cookie is outside the reserved fault namespace")
    approved = fault(data["case"], ingress, cookie)
    require(isinstance(ingress, str) and ingress.isdecimal() and 0 < int(ingress) < 65280,
            "Manifest ingress is invalid")
    require(data.get("planned") == [approved] and data.get("intents") in ([], [approved]),
            "Manifest requests an unsupported deletion")
    require(set(data["before"]) == {identity(item) for item in baseline(ingress)},
            "Manifest baseline differs")
    for key, item in data["before"].items():
        require(identity(item["definition"]) == key, "Manifest baseline identity differs")
    transaction = object.__new__(Transaction)
    transaction.ovs, transaction.path, transaction.data = ovs, path, data
    return transaction


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--self-test", action="store_true")
    group.add_argument("--plan", choices=CASES)
    group.add_argument("--apply", choices=CASES)
    group.add_argument("--recover", type=Path, metavar="MANIFEST")
    args = parser.parse_args()
    require(os.geteuid() != 0, "Run as the lab operator after sudo -v, not as root")
    os.umask(0o077)
    repo = Path(__file__).resolve().parents[2]
    check_sources(repo)
    ovs = OVS()
    # Signals enter the ordinary exception/rollback path. SIGKILL needs --recover.
    def interrupted(number, frame):
        raise InterruptedError(f"Interrupted by signal {number}")
    for number in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(number, interrupted)
    with operation_lock(STATE):
        parent = STATE / "faults"
        parent.mkdir(mode=0o700, exist_ok=True)
        active = parent / "active.json"
        if args.recover:
            path = args.recover.absolute()
            require(active.exists() and json.loads(active.read_text())["manifest"] == str(path),
                    "Active-fault pointer differs; review required")
            transaction = load_recovery(ovs, path, STATE)
            try:
                transaction.recover()
            except BaseException as error:
                transaction.data.update(status="recovery_failed", recovery_error=str(error))
                transaction.save()
                raise
            active.unlink()
            print("STATUS: recovered\nMANIFEST:", path)
            return
        require(not active.exists(), "An earlier fault needs recovery; inspect faults/active.json")
        if args.self_test:
            folder = parent / ("safety-" + uuid.uuid4().hex[:12])
            folder.mkdir(mode=0o700)
            print("REPORT:", folder / "report.json", flush=True)
            path, report = self_test(ovs, folder)
            for message in report["checks"]:
                print("PASS:", message)
            print("STATUS: safety_test_passed\nREPORT:", path)
            return
        ingress = live_baseline(ovs)
        case = args.plan or args.apply
        cookie = FAULT_PREFIX + 1 + uuid.uuid4().int % 0xFFFFFF
        value = fault(case, ingress, cookie)
        if args.plan:
            print("STATUS: plan_only\nADD:", encode(value))
            print("RECOVERY: --strict del-flows sw2", encode(value, delete=True))
            return
        folder = parent / ("fault-" + uuid.uuid4().hex[:12])
        folder.mkdir(mode=0o700)
        path = folder / "manifest.json"
        transaction = Transaction(ovs, path, "sw2", [value], case=case)
        transaction.data.update(ingress=ingress, cookie=cookie, policy_sha256=POLICY_SHA256,
                                git_head=git(repo, "rev-parse", "HEAD").decode().strip())
        transaction.save()
        write_json(active, {"manifest": str(path)})
        print("MANIFEST:", path, flush=True)
        try:
            transaction.apply()
        except BaseException:
            if transaction.data["status"] == "recovered":
                active.unlink()
            raise
        print("STATUS: fault_active\nRecover with: python3 lab/scripts/traffic_filtering_faults.py --recover", path)


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as error:
        print("STOP:", error, file=sys.stderr)
        sys.exit(1)
