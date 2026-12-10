#!/usr/bin/env python3
"""Operator-only fault for the owned HR2 HTTP 8080 service.

--check reads identities and sends bounded local HTTP checks. --exercise stops
and restores 8080 in one invocation. --stop leaves it off until --recover.
8081 and OpenFlow rules are preserved. These actions do not run the formal matrix.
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

import prepare_traffic_filtering_http as http
from prepare_traffic_filtering_tools import DOCKER, ensure_tools
from traffic_filtering_collector import git, utc_now
from traffic_filtering_faults import (
    OVS, STATE, assert_preserved, check_sources, live_baseline,
    operation_lock, require, write_json,
)

PINS = {
    "prepare_traffic_filtering_http.py":
        "c7f72ca47cdd8329c9c5f4077a21dbd61134496c5eefdafcd5871039da7115be",
    "prepare_traffic_filtering_tools.py":
        "eca5a5a66acc0dc07e7ef06dd0a8e0117f26b075009b4e25116a97305cd5d0c3",
    "traffic_filtering_faults.py":
        "34e789eae8427533b615bbee298f3360713cf5df9aa1bcf60a22c8a9ceaba6eb",
}
STOP_SCRIPT = r'''set -eu
set -f
target_pid=$1
expected_ticks=$2
operation=$3
case "$operation" in verify|terminate) :;; *) exit 65;; esac
case "$target_pid:$expected_ticks" in *[!0-9:]*|:*|*:) exit 65;; esac
[ "$target_pid" -gt 1 ] || exit 65
[ "$(/bin/busybox id -u)" = 65534 ] || exit 65
[ -r "/proc/$target_pid/stat" ] || exit 44
process_stat=$(/bin/cat "/proc/$target_pid/stat")
process_fields=${process_stat##*) }
set -- $process_fields
[ "$#" -ge 20 ] || exit 65
[ "$1" != Z ] && [ "$1" != X ] || exit 44
[ "${20}" = "$expected_ticks" ] || exit 65
if [ "$operation" = terminate ]; then
    /bin/busybox kill -TERM "$target_pid"
fi
'''
WRITE_IDENTITY = (
    'set -eu; umask 077; '
    '[ ! -L "$1" ] && [ ! -L "$1.tmp" ] || exit 65; '
    'if [ -e "$1" ]; then [ -f "$1" ] || exit 65; fi; '
    'if [ -e "$1.tmp" ]; then [ -f "$1.tmp" ] || exit 65; fi; '
    'cat > "$1.tmp"; mv -f "$1.tmp" "$1"'
)


def code_hash():
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


@contextmanager
def http_lock():
    http.LOCK_FILE.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd = os.open(http.LOCK_FILE, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a") as lock:
        require(os.fstat(lock.fileno()).st_uid == os.geteuid(), "HTTP lock owner differs")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Another HTTP preparation operation is running")
        yield


class Backend:
    def __init__(self, ovs, container):
        self.ovs, self.container = ovs, container
        self.operations = []

    @contextmanager
    def pinned(self):
        """Use the inspected container ID for every helper call, including startup."""
        require(http.container_identity() == self.container,
                "Named HR2 container differs from the approved identity")
        previous = http.HR2
        http.HR2 = self.container["container_id"]
        try:
            yield self
        finally:
            http.HR2 = previous

    def inspect(self):
        require(http.container_identity() == self.container, "HR2 restarted or was replaced")
        result = {"container": self.container, "services": {}, "records": {}, "contents": {}}
        for port in (8080, 8081):
            key = str(port)
            result["services"][key] = http.service_identity(port, self.container)
            raw = http.optional_file(f"{http.RUNTIME}/{port}.identity.json")
            result["records"][key] = None if raw is None else json.loads(raw)
            result["contents"][key] = http.optional_file(f"{http.WEBROOT}/{port}/health.txt")
        require(http.container_identity() == self.container, "HR2 changed during inspection")
        return result

    def healthy(self, port):
        http.check_health(port)

    def unavailable(self):
        result = http.execute("/usr/bin/curl", "-q", "--noproxy", "*", "--retry", "0",
                              "--connect-timeout", "1", "--max-time", "3", "--max-filesize", "256",
                              "--fail", "--silent", "--show-error", "--write-out", "\n%{http_code}",
                              "http://192.168.10.12:8080/health.txt", check=False)
        evidence = {"exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr}
        require(result.returncode == 7 and result.stdout.strip() == "000",
                "Expected local connection refusal after stopping the listener")
        return evidence

    def signal_stop(self, service):
        # service_identity verifies UID/GID, argv, data-IP listener and its socket
        # owner. The fixed in-container command rechecks start_ticks before TERM.
        require(http.service_identity(8080, self.container) == service,
                "8080 process identity changed before signal")
        entry = {"operation": "signal_owned_8080", "container": self.container,
                 "pid": service["pid"], "start_ticks": service["start_ticks"],
                 "argv": DOCKER + ["exec", "--user", "65534:65534",
                    self.container["container_id"], "/bin/sh", "-c", STOP_SCRIPT,
                    "ntip-stop-8080", str(service["pid"]), str(service["start_ticks"]), "terminate"],
                 "started_at": utc_now()}
        self.operations.append(entry)
        try:
            result = http.execute("/bin/sh", "-c", STOP_SCRIPT, "ntip-stop-8080",
                                  str(service["pid"]), str(service["start_ticks"]), "terminate", check=False)
            entry.update(returncode=result.returncode, stdout=result.stdout, stderr=result.stderr)
            require(result.returncode == 0, "Owned service signal failed or identity changed")
        finally:
            entry["ended_at"] = utc_now()
        for _ in range(20):
            if http.service_identity(8080, self.container) is None:
                return
            time.sleep(0.1)
        raise RuntimeError("8080 did not stop within the bounded wait; no SIGKILL fallback")

    def verify_signal_target(self, service):
        http.execute("/bin/sh", "-c", STOP_SCRIPT, "ntip-verify-8080",
                     str(service["pid"]), str(service["start_ticks"]), "verify")
        listing = http.execute("/bin/busybox", "kill", "-l").stdout
        require("TERM" in listing, "BusyBox TERM signal support is unavailable")

    def start(self):
        self.operations.append({"operation": "start_owned_8080", "container": self.container,
                                "source_sha256": PINS["prepare_traffic_filtering_http.py"],
                                "started_at": utc_now()})
        http.start_service(8080)
        self.operations[-1]["ended_at"] = utc_now()

    def save_identity(self, service):
        http.execute("/bin/sh", "-c", WRITE_IDENTITY, "ntip-identity",
                     "/run/ntip-http/8080.identity.json", input=json.dumps(service) + "\n")

    def network(self):
        return {"context": self.ovs.context("sw2"), "flows": self.ovs.snapshot("sw2")}

    def logs(self):
        return {"ovs": self.ovs.commands, "service_operations": self.operations}


def assert_control(before, current):
    require(current["container"] == before["container"], "Container identity changed")
    require(current["services"]["8081"] == before["services"]["8081"]
            and current["records"]["8081"] == before["records"]["8081"],
            "8081 identity changed; stop for review")
    require(current["contents"] == before["contents"], "HTTP fixture content changed")


class ServiceFault:
    def __init__(self, backend, path):
        require(not path.exists(), "Manifest already exists")
        self.backend, self.path = backend, path
        before = backend.inspect()
        for port in ("8080", "8081"):
            require(before["services"][port] is not None and before["records"][port]
                    == before["services"][port], "Service needs preparation or identity refresh")
            require(before["contents"][port] == f"NTIP-HTTP-{port}\n", "Unexpected HTTP fixture")
            backend.healthy(int(port))
        backend.verify_signal_target(before["services"]["8080"])
        require(backend.inspect() == before, "Service changed during preflight")
        self.data = {"schema_version": 1, "kind": "owned_service_fault", "port": 8080,
                     "formal_validation_run": False, "before": before,
                     "network_before": backend.network(), "code_sha256": code_hash(),
                     "source_pins": PINS, "stop_intent": False, "restart_intent": False,
                     "status": "prepared", "created_at": utc_now()}
        self.save()

    def save(self):
        self.data["operations"] = self.backend.logs()
        write_json(self.path, self.data)

    def check_network(self):
        current = self.backend.network()
        old = self.data["network_before"]
        require(current["context"] == old["context"], "OVS/port context changed")
        assert_preserved(old["flows"], current["flows"])

    def stop(self):
        try:
            self.check_network()
            require(self.backend.inspect() == self.data["before"], "Service changed before stop")
            self.data.update(stop_intent=True, status="stopping")
            self.save()
            self.backend.signal_stop(self.data["before"]["services"]["8080"])
            after = self.backend.inspect()
            assert_control(self.data["before"], after)
            require(after["services"]["8080"] is None, "8080 still has a live listener")
            refusal = self.backend.unavailable()
            self.backend.healthy(8081)
            self.check_network()
            self.data.update(status="stopped", stopped_state=after,
                             local_refusal=refusal, stopped_at=utc_now())
            self.save()
        except BaseException as error:
            self.data["stop_error"] = str(error)
            try:
                self.recover()
            except BaseException as recovery_error:
                self.data.update(status="recovery_failed", recovery_error=str(recovery_error))
                self.save()
                raise RuntimeError(f"Recovery failed; retain manifest {self.path}") from recovery_error
            raise

    def recover(self):
        try:
            self._recover()
        except BaseException as error:
            self.data.update(status="recovery_failed", recovery_error=str(error))
            self.save()
            raise

    def _recover(self):
        self.check_network()
        before = self.data["before"]
        current = self.backend.inspect()
        assert_control(before, current)
        live = current["services"]["8080"]
        old = before["services"]["8080"]
        if live is None:
            require(self.data["stop_intent"], "No recorded stop intent; do not start a service")
            require(current["records"]["8080"] == before["records"]["8080"],
                    "8080 identity record changed while stopped")
            self.data.update(restart_intent=True, status="restarting")
            self.save()
            self.backend.start()
        elif live != old:
            require(self.data["restart_intent"] and current["records"]["8080"] in
                    (before["records"]["8080"], live),
                    "Unexpected replacement service; do not signal or replace it")
        else:
            require(current["records"]["8080"] == before["records"]["8080"],
                    "Original 8080 identity record changed")
        self.backend.healthy(8080)
        self.backend.healthy(8081)
        after = self.backend.inspect()
        assert_control(before, after)
        require(after["services"]["8080"] is not None, "8080 restart not verified")
        self.backend.save_identity(after["services"]["8080"])
        final = self.backend.inspect()
        assert_control(before, final)
        require(final["services"]["8080"] == after["services"]["8080"]
                and final["records"]["8080"] == final["services"]["8080"],
                "Restored 8080 identity is inconsistent")
        self.check_network()
        self.data.update(status="recovered", recovered_state=final, recovered_at=utc_now())
        self.save()


def verify_sources(repo):
    check_sources(repo)
    for name, digest in PINS.items():
        relative = "lab/scripts/" + name
        source = (repo / relative).read_bytes()
        require(hashlib.sha256(source).hexdigest() == digest
                and source == git(repo, "show", "HEAD:" + relative),
                f"Dependency differs from its approved/committed source: {name}")
    ensure_tools(install=False)


def load_fault(backend, path):
    require(path.parent.parent == STATE / "faults" and path.name == "manifest.json"
            and not path.is_symlink(), "Manifest path is outside the fault directory")
    data = json.loads(path.read_text())
    require(data.get("schema_version") == 1 and data.get("kind") == "owned_service_fault"
            and data.get("port") == 8080 and data.get("source_pins") == PINS
            and data.get("code_sha256") == code_hash(), "Unsupported or changed service-fault manifest")
    require(all(type(data.get(flag)) is bool for flag in ("stop_intent", "restart_intent")),
            "Manifest intent flags are invalid")
    require(data["before"]["container"] == backend.container, "HR2 was replaced or restarted")
    for port in (8080, 8081):
        service = data["before"]["services"][str(port)]
        expected_argv = ["/bin/busybox-extras", "httpd", "-f", "-c", "/dev/null", "-p",
                         f"192.168.10.12:{port}", "-h", f"/srv/ntip-http/{port}"]
        require(service["port"] == port and service["container_id"] == backend.container["container_id"]
                and service["container_started_at"] == backend.container["container_started_at"]
                and service["uid"] == service["gid"] == 65534 and service["argv"] == expected_argv
                and type(service["pid"]) is int and 1 < service["pid"] < 2**31
                and type(service["start_ticks"]) is int and service["start_ticks"] > 0,
                "Manifest does not describe the approved service")
    fault = object.__new__(ServiceFault)
    fault.backend, fault.path, fault.data = backend, path, data
    return fault


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--check", action="store_true")
    modes.add_argument("--exercise", action="store_true")
    modes.add_argument("--stop", action="store_true")
    modes.add_argument("--recover", type=Path, metavar="MANIFEST")
    args = parser.parse_args()
    require(os.geteuid() != 0, "Run as the lab operator after sudo -v, not as root")
    os.umask(0o077)
    repo = Path(__file__).resolve().parents[2]
    verify_sources(repo)
    def interrupted(number, frame):
        raise InterruptedError(f"Interrupted by signal {number}")
    for number in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(number, interrupted)
    with operation_lock(STATE), http_lock():
        container = http.container_identity()
        backend = Backend(OVS(), container)
        parent = STATE / "faults"
        parent.mkdir(mode=0o700, exist_ok=True)
        active = parent / "active.json"
        with backend.pinned():
            if args.recover:
                path = args.recover.absolute()
                require(active.exists() and json.loads(active.read_text())["manifest"] == str(path),
                        "Active-fault pointer differs; review required")
                transaction = load_fault(backend, path)
                try:
                    transaction.recover()
                except BaseException as error:
                    transaction.data.update(status="recovery_failed", recovery_error=str(error))
                    transaction.save()
                    raise
                active.unlink()
                print("STATUS: service_recovered\nMANIFEST:", path)
                return
            require(not active.exists(), "An earlier fault needs recovery; inspect faults/active.json")
            live_baseline(backend.ovs)
            folder = parent / ("service-" + uuid.uuid4().hex[:12])
            folder.mkdir(mode=0o700)
            path = folder / "manifest.json"
            transaction = ServiceFault(backend, path)
            transaction.data["git_head"] = git(repo, "rev-parse", "HEAD").decode().strip()
            transaction.save()
            print("MANIFEST:", path, flush=True)
            if args.check:
                transaction.data["status"] = "check_passed"
                transaction.save()
                print("STATUS: service_check_passed")
                return
            write_json(active, {"manifest": str(path)})
            try:
                transaction.stop()
                print("PASS: owned 8080 stopped; local connection refused; 8081 unchanged", flush=True)
                if args.exercise:
                    transaction.recover()
                    print("PASS: 8080 restored with HTTP 200 and a verified identity")
                    print("PASS: 8081 identity and SW2 rules preserved")
                    print("STATUS: service_exercise_passed")
                else:
                    print("STATUS: service_stopped\nRecover with: python3 lab/scripts/traffic_filtering_service_fault.py --recover", path)
            except BaseException as error:
                # Interruptions between stopping and the explicit restore also
                # take the recovery path. Failed recovery remains for review.
                if transaction.data["status"] not in {"recovered", "recovery_failed"}:
                    try:
                        transaction.recover()
                    except BaseException as recovery_error:
                        raise RuntimeError(f"Recovery failed; retain manifest {path}") from recovery_error
                raise
            finally:
                if transaction.data["status"] == "recovered":
                    active.unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as error:
        print("STOP:", error, file=sys.stderr)
        sys.exit(1)
