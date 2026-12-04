#!/usr/bin/env python3
"""Collect bounded HTTP evidence without changing flows or service state.

--check only reads. --collect makes three remote requests and two local health
requests. Classification is separate. All completed/failed captures are retained.
"""
import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import time
import uuid

POLICY_SHA256 = "e607644d558a4299dc1f1f9ee694c5e58196d3ec74729190e0a0c4aaab14a375"
OBSERVER = "/usr/local/libexec/ntip-observe"
PROBER = "/usr/local/libexec/ntip-probe"
LIMITS = {"attempts": 3, "pause_s": 1, "before_s": 5, "after_s": 2,
          "local_s": 10, "ttl_s": 120}
RUNTIME_CODE = '''import json, os
from pathlib import Path
p = Path('/run/openvswitch/ovs-vswitchd.pid')
pid = int(p.read_text().strip())
s = Path(f'/proc/{pid}/stat').read_text()
if s.split('(', 1)[1].rsplit(')', 1)[0] != 'ovs-vswitchd' or int(p.read_text().strip()) != pid:
    raise SystemExit('OVS identity changed during read')
print(json.dumps({'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
 'pid': pid, 'start_ticks': int(s.rsplit(')', 1)[1].split()[19]),
 'reader_uid': os.geteuid(), 'reader_gid': os.getegid()}))
'''


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def elapsed(end_ns, start_ns):
    return (end_ns - start_ns) / 1_000_000_000


def record_ok(record):
    return record["error"] is None and record["returncode"] == 0


def parse_flows(text):
    """Preserve unknown matches/actions for the classifier's support gate."""
    found = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or re.match(r"^(OFPST|NXST)_FLOW reply", line):
            continue
        left, separator, actions = line.partition(" actions=")
        if not separator or not actions or not left.startswith("cookie="):
            raise ValueError("Unrecognized flow output")
        fields, protocol = {}, []
        for token in left.split(","):
            token = token.strip()
            if "=" in token:
                key, value = token.split("=", 1)
                if key in fields:
                    raise ValueError("Duplicate flow field")
                fields[key] = value
            elif token:
                protocol.append(token)
        duration = float(fields["duration"].removesuffix("s"))
        packets, byte_count = int(fields["n_packets"]), int(fields["n_bytes"])
        if not math.isfinite(duration) or min(duration, packets, byte_count) < 0:
            raise ValueError("Invalid flow statistic")
        definition = {key: value for key, value in fields.items()
                      if key not in {"duration", "n_packets", "n_bytes", "idle_age", "hard_age"}}
        definition.update(protocol=sorted(protocol), actions=actions.strip())
        identity = digest(canonical(definition))
        if identity in found:
            raise ValueError("Duplicate flow identity")
        found[identity] = {"definition": definition, "duration_s": duration,
                           "n_packets": packets, "n_bytes": byte_count}
    if not found:
        raise ValueError("Empty flow table")
    return found


def parse_http(record, port):
    """A Docker/helper failure is not a failed HTTP request."""
    match = re.fullmatch(r"(.*)\nNTIP_HTTP_STATUS=([0-9]{3})\n",
                         record["stdout"], flags=re.DOTALL)
    status_code, body = (int(match[2]), match[1]) if match else (None, None)
    curl_codes = {0, 7, 18, 22, 28, 52, 55, 56, 63}
    valid = (record["error"] is None and match is not None
             and record["returncode"] in curl_codes)
    if record["returncode"] == 0 and status_code == 0:
        valid = False
    success = bool(valid and record["returncode"] == 0 and status_code == 200
                   and body == f"NTIP-HTTP-{port}\n")
    return {"channel_valid": bool(valid), "status": status_code,
            "marker_matches": body == f"NTIP-HTTP-{port}\n", "success": success,
            "network_failure": bool(valid and status_code == 0
                                     and record["returncode"] in {7, 28, 52, 55, 56})}


def parse_listeners(text, port):
    lines = text.splitlines()
    if not lines or lines[0].split()[:4] != ["sl", "local_address", "rem_address", "st"]:
        raise ValueError("Missing TCP listener header")
    listeners = []
    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 4 or not re.fullmatch(r"[0-9A-Fa-f]{2}", fields[3]):
            raise ValueError("Incomplete TCP row")
        if fields[3] != "0A":
            continue
        address, raw_port = fields[1].split(":")
        if len(address) != 8:
            raise ValueError("Invalid IPv4 listener")
        decoded = str(ipaddress.IPv4Address(bytes.fromhex(address)[::-1]))
        if int(raw_port, 16) == port:
            listeners.append(decoded)
    return {"addresses": sorted(set(listeners)),
            "data_listener": bool({"192.168.10.12", "0.0.0.0"} & set(listeners))}


def ovs_value(value):
    if isinstance(value, list) and len(value) == 2 and value[0] == "set":
        return value[1]
    return value


def parse_context(ports, vlans):
    mapping = {name: int(number) for number, name in
               re.findall(r"^\s*(\d+)\(([^)]+)\):", ports, re.MULTILINE)}
    if set(mapping) != {"sw2p1", "sw2p2", "sw2p3", "sw2p4"}:
        raise ValueError("Unexpected SW2 port map")
    if len(set(mapping.values())) != 4 or any(not 0 < n < 65280 for n in mapping.values()):
        raise ValueError("Invalid SW2 ofport")
    raw = json.loads(vlans)
    rows = [dict(zip(raw["headings"], row)) for row in raw["data"]]
    normalized = {row["name"]: {key: ovs_value(value)
                               for key, value in row.items() if key != "name"}
                  for row in rows}
    if len(rows) != 4 or set(normalized) != set(mapping):
        raise ValueError("Unexpected VLAN inventory")
    for name, vlan in (("sw2p2", 10), ("sw2p3", 20)):
        if normalized[name] != {"vlan_mode": "access", "tag": vlan, "trunks": []}:
            raise ValueError("Access VLAN differs from lab baseline")
    for name in ("sw2p1", "sw2p4"):
        row = normalized[name]
        if (row["vlan_mode"] != "trunk" or row["tag"] != []
                or sorted(row["trunks"]) != [10, 20]):
            raise ValueError("Trunk VLANs differ from lab baseline")
        row["trunks"] = sorted(row["trunks"])
    return {"ofports": mapping, "vlans": normalized}


def check_counter_window(before, after):
    first, last = parse_flows(before["stdout"]), parse_flows(after["stdout"])
    if first.keys() != last.keys():
        raise ValueError("Flow definitions changed")
    deltas = {}
    for identity, old in first.items():
        new = last[identity]
        packets, byte_count = (new["n_packets"] - old["n_packets"],
                               new["n_bytes"] - old["n_bytes"])
        # Query intervals bound installation time; 20ms allows printed precision.
        old_origin = (before["started_ns"] / 1e9 - old["duration_s"] - .02,
                      before["ended_ns"] / 1e9 - old["duration_s"] + .02)
        new_origin = (after["started_ns"] / 1e9 - new["duration_s"] - .02,
                      after["ended_ns"] / 1e9 - new["duration_s"] + .02)
        if (min(packets, byte_count) < 0
                or max(old_origin[0], new_origin[0]) > min(old_origin[1], new_origin[1])):
            raise ValueError("Flow counter reset or rule recreation")
        deltas[identity] = {"n_packets": packets, "n_bytes": byte_count}
    return deltas


def candidate_activity(before, after, port, ingress):
    """Only controls optional statistics polling; it makes no diagnosis."""
    deltas = check_counter_window(before, after)
    for identity, entry in parse_flows(after["stdout"]).items():
        rule = entry["definition"]
        try:
            matches = (rule.get("table", "0") == "0" and "tcp" in rule["protocol"]
                       and rule.get("in_port") == str(ingress) and rule.get("dl_vlan") == "10"
                       and ipaddress.IPv4Address("192.168.10.11") in
                       ipaddress.IPv4Network(rule["nw_src"], strict=False)
                       and ipaddress.IPv4Address("192.168.10.12") in
                       ipaddress.IPv4Network(rule["nw_dst"], strict=False)
                       and rule.get("tp_dst", str(port)) == str(port))
        except (KeyError, ValueError):
            matches = False
        if matches and deltas[identity]["n_packets"] > 0:
            return True
    return False


def git(repo, *args):
    return subprocess.check_output(["/usr/bin/git", "-C", str(repo), *args],
                                   stderr=subprocess.PIPE, timeout=5)


def trusted_helpers(repo):
    evidence = {}
    for stem, installed in (("ntip_observe.sh", OBSERVER), ("ntip_probe.sh", PROBER)):
        relative = "lab/scripts/" + stem
        source, target = (repo / relative).read_bytes(), Path(installed)
        for component in reversed([target, *target.parents]):
            details = component.lstat()
            if (stat.S_ISLNK(details.st_mode) or details.st_uid != 0 or details.st_mode & 0o022):
                raise ValueError(f"Untrusted installed helper path: {component}")
        details = target.stat()
        if (not stat.S_ISREG(details.st_mode) or details.st_gid != 0
                or stat.S_IMODE(details.st_mode) != 0o755):
            raise ValueError(f"Unexpected helper ownership/mode: {target}")
        actual = target.read_bytes()
        if source != actual or source != git(repo, "show", "HEAD:" + relative):
            raise ValueError(f"Helper differs from installed or committed source: {stem}")
        evidence[stem] = {"source_sha256": digest(source), "installed_sha256": digest(actual),
                          "mode": "0755", "owner": "root:root", "path": installed}
    return evidence


class Collector:
    def __init__(self, repo, folder, mode, port, isolated):
        self.repo, self.folder, self.port = repo, folder, port
        self.bundle = {"schema_version": 1, "run_id": folder.name,
                       "kind": "setup_check" if mode == "check" else "evidence_collection",
                       "formal_validation_run": False, "status": "collecting",
                       "started_utc": utc_now(), "started_ns": time.monotonic_ns(),
                       "lab": "ospftest", "limits": LIMITS.copy(), "port": port,
                       "isolation": {"operator_confirmed": isolated,
                                     "scope": "single operator; no other matching traffic",
                                     "automatic_isolation_proven": False},
                       "records": [], "attempts": [], "issues": []}
        self.save()

    def save(self):
        temporary = self.folder / "capsule.json.tmp"
        with temporary.open("w", encoding="utf-8") as stream:
            json.dump(self.bundle, stream, indent=2, ensure_ascii=False, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(self.folder / "capsule.json")

    def execute(self, role, operation, deadline=None):
        if role not in ("observer", "prober"):
            raise ValueError("Unapproved role")
        command = ["/usr/bin/sudo", "-n", "-H", "-u", "ntip-" + role, "--"]
        if role == "observer" and operation == "runtime":
            command += ["/usr/bin/python3", "-I", "-c", RUNTIME_CODE]
        else:
            allowed = ({"sw2-flows", "sw2-ports", "sw2-vlans", "hr2-tcp"}
                       if role == "observer" else
                       {"hr1-8080", "hr1-8081", "hr2-8080", "hr2-8081"})
            if operation not in allowed:
                raise ValueError("Unapproved operation")
            command += ["/usr/bin/sudo", "-n", OBSERVER if role == "observer" else PROBER,
                        operation]
        record = {"id": f"r{len(self.bundle['records']) + 1:04d}", "role": role,
                  "operation": operation, "argv": command,
                  "started_utc": utc_now(), "started_ns": time.monotonic_ns(),
                  "ended_utc": None, "ended_ns": None, "returncode": None,
                  "stdout": "", "stderr": "", "error": "interrupted_or_incomplete"}
        self.bundle["records"].append(record)
        self.save()
        budget = 8 if deadline is None else min(8, deadline - time.monotonic())
        if budget <= 0:
            record["error"] = "capture_deadline_exceeded"
        else:
            try:
                result = subprocess.run(command, capture_output=True, timeout=budget,
                                        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
                record.update(returncode=result.returncode,
                              stdout=result.stdout.decode("utf-8", errors="replace"),
                              stderr=result.stderr.decode("utf-8", errors="replace"), error=None)
            except subprocess.TimeoutExpired as error:
                record.update(stdout=(error.stdout or b"").decode("utf-8", errors="replace"),
                              stderr=(error.stderr or b"").decode("utf-8", errors="replace"),
                              error="channel_timeout")
            except OSError as error:
                record["error"] = f"channel_error: {error}"
        record.update(ended_utc=utc_now(), ended_ns=time.monotonic_ns())
        self.save()
        return record

    def runtime(self, deadline=None):
        record = self.execute("observer", "runtime", deadline)
        if not record_ok(record):
            raise ValueError("OVS runtime identity read failed")
        data = json.loads(record["stdout"])
        account = pwd.getpwnam("ntip-observer")
        if data["reader_uid"] != account.pw_uid or data["reader_gid"] != account.pw_gid:
            raise ValueError("OVS reader identity differs from observer")
        uuid.UUID(data["boot_id"])
        if data["pid"] <= 0 or data["start_ticks"] < 0:
            raise ValueError("Invalid OVS runtime identity")
        return record, data

    def snapshot(self, deadline=None):
        first, identity = self.runtime(deadline)
        flows = self.execute("observer", "sw2-flows", deadline)
        last, ending_identity = self.runtime(deadline)
        if not record_ok(flows):
            raise ValueError("Flow read failed")
        parsed = parse_flows(flows["stdout"])
        if identity != ending_identity:
            raise ValueError("OVS restarted during flow snapshot")
        if self.bundle.setdefault("ovs_identity", identity) != identity:
            raise ValueError("OVS restarted during collection")
        return {"runtime_before": first["id"], "flows": flows["id"],
                "runtime_after": last["id"],
                "definition_sha256": digest(canonical(sorted(parsed)))}

    def lookup(self, record_id):
        return next(record for record in self.bundle["records"] if record["id"] == record_id)

    def context(self):
        ports = self.execute("observer", "sw2-ports")
        vlans = self.execute("observer", "sw2-vlans")
        if not record_ok(ports) or not record_ok(vlans):
            raise ValueError("Port/VLAN read failed")
        return {"ports_record": ports["id"], "vlans_record": vlans["id"],
                "parsed": parse_context(ports["stdout"], vlans["stdout"])}

    def local(self):
        tcp = self.execute("observer", "hr2-tcp")
        probe = self.execute("prober", f"hr2-{self.port}")
        if not record_ok(tcp):
            raise ValueError("HR2 listener read failed")
        result = parse_http(probe, self.port)
        if not result["channel_valid"]:
            raise ValueError("Local HTTP evidence channel failed")
        return {"tcp_record": tcp["id"], "probe_record": probe["id"],
                "listener": parse_listeners(tcp["stdout"], self.port), "http": result}

    def prepare(self):
        self.bundle["code"] = {"git_head": git(self.repo, "rev-parse", "HEAD").decode().strip(),
                               "collector_sha256": digest(Path(__file__).read_bytes()),
                               "python": sys.version.split()[0]}
        self.bundle["helpers"] = trusted_helpers(self.repo)
        policy_path = self.repo / "lab/configs/traffic_filtering_policy.json"
        policy = policy_path.read_bytes()
        if digest(policy) != POLICY_SHA256 or policy != git(
                self.repo, "show", "HEAD:lab/configs/traffic_filtering_policy.json"):
            raise ValueError("Policy differs from approved or committed bytes")
        self.bundle["policy"] = {"sha256": digest(policy), "content": json.loads(policy)}
        self.bundle["accounts"] = {}
        for name in ("ntip-observer", "ntip-prober"):
            account = pwd.getpwnam(name)
            groups = sorted(set(os.getgrouplist(name, account.pw_gid)))
            if groups != [account.pw_gid]:
                raise ValueError(f"Unexpected supplementary groups: {name}")
            self.bundle["accounts"][name] = {"uid": account.pw_uid,
                                              "gid": account.pw_gid, "groups": groups}
        self.bundle["context_before"] = self.context()
        self.bundle["initial_snapshot"] = self.snapshot()
        tcp = self.execute("observer", "hr2-tcp")
        if not record_ok(tcp):
            raise ValueError("Listener preflight read failed")
        self.bundle["listeners_preflight"] = {
            "record": tcp["id"],
            "8080": parse_listeners(tcp["stdout"], 8080),
            "8081": parse_listeners(tcp["stdout"], 8081)}
        self.save()

    def collect(self):
        self.bundle["local_before"] = self.local()
        for number in range(1, 4):
            attempt = {"number": number, "after_polls": []}
            self.bundle["attempts"].append(attempt)
            attempt["before"] = self.snapshot()
            probe = self.execute("prober", f"hr1-{self.port}")
            attempt["probe_record"] = probe["id"]
            attempt["http"] = parse_http(probe, self.port)
            if not attempt["http"]["channel_valid"]:
                raise ValueError("Remote HTTP evidence channel failed")
            deadline = probe["ended_ns"] / 1e9 + LIMITS["after_s"]
            while True:
                captured = self.snapshot(deadline)
                attempt["after_polls"].append(captured)
                previous = self.lookup(attempt["before"]["flows"])
                current = self.lookup(captured["flows"])
                active = candidate_activity(previous, current, self.port,
                    self.bundle["context_before"]["parsed"]["ofports"]["sw2p1"])
                if active or deadline - time.monotonic() < .55:
                    break
                time.sleep(.15)
            attempt["after"] = attempt["after_polls"][-1]
            attempt["deltas"] = check_counter_window(previous, current)
            self.save()
            if number < 3:
                time.sleep(LIMITS["pause_s"])
        self.bundle["local_after"] = self.local()
        self.bundle["context_after"] = self.context()
        self.bundle["final_snapshot"] = self.snapshot()
        if self.bundle["context_before"]["parsed"] != self.bundle["context_after"]["parsed"]:
            raise ValueError("Port or VLAN context changed")
        if self.bundle["helpers"] != trusted_helpers(self.repo):
            raise ValueError("Helper bytes or metadata changed during collection")
        if self.bundle["code"]["git_head"] != git(self.repo, "rev-parse", "HEAD").decode().strip():
            raise ValueError("Git HEAD changed during collection")
        policy = (self.repo / "lab/configs/traffic_filtering_policy.json").read_bytes()
        if digest(policy) != self.bundle["policy"]["sha256"]:
            raise ValueError("Policy changed during collection")
        self.check_windows()

    def check_windows(self):
        attempts = self.bundle["attempts"]
        if len(attempts) != 3:
            raise ValueError("Three attempts are required")
        flow_records = [record for record in self.bundle["records"]
                        if record["operation"] == "sw2-flows"]
        origins = {}
        for before, after in zip(flow_records, flow_records[1:]):
            check_counter_window(before, after)
        for record in flow_records:
            for identity, flow in parse_flows(record["stdout"]).items():
                lower = record["started_ns"] / 1e9 - flow["duration_s"] - .02
                upper = record["ended_ns"] / 1e9 - flow["duration_s"] + .02
                old_lower, old_upper = origins.get(identity, (lower, upper))
                origins[identity] = (max(lower, old_lower), min(upper, old_upper))
                if origins[identity][0] > origins[identity][1]:
                    raise ValueError("Flow creation time changed across snapshots")
        for attempt in attempts:
            before = self.lookup(attempt["before"]["flows"])
            probe = self.lookup(attempt["probe_record"])
            gap = elapsed(probe["started_ns"], before["ended_ns"])
            if not 0 <= gap <= LIMITS["before_s"]:
                raise ValueError("Before snapshot outside freshness window")
            for snapshot in attempt["after_polls"]:
                after = self.lookup(snapshot["runtime_after"])
                if not 0 <= elapsed(after["ended_ns"], probe["ended_ns"]) <= LIMITS["after_s"]:
                    raise ValueError("After snapshot outside freshness window")
        first_probe = self.lookup(attempts[0]["probe_record"])
        last_probe = self.lookup(attempts[-1]["probe_record"])
        for record_id in (self.bundle["local_before"]["tcp_record"],
                          self.bundle["local_before"]["probe_record"]):
            local = self.lookup(record_id)
            if not 0 <= elapsed(first_probe["started_ns"], local["started_ns"]) <= LIMITS["local_s"]:
                raise ValueError("Local precheck outside freshness window")
        for record_id in (self.bundle["local_after"]["tcp_record"],
                          self.bundle["local_after"]["probe_record"]):
            local = self.lookup(record_id)
            if not 0 <= elapsed(local["ended_ns"], last_probe["ended_ns"]) <= LIMITS["local_s"]:
                raise ValueError("Local postcheck outside freshness window")
        origin = datetime.fromisoformat(self.bundle["started_utc"])
        for record in self.bundle["records"]:
            for edge in ("started", "ended"):
                if record[edge + "_ns"] is None:
                    raise ValueError("Incomplete command record")
                wall = (datetime.fromisoformat(record[edge + "_utc"]) - origin).total_seconds()
                mono = elapsed(record[edge + "_ns"], self.bundle["started_ns"])
                if abs(wall - mono) > .5:
                    raise ValueError("Wall clock changed during collection")
        if elapsed(time.monotonic_ns(), self.bundle["started_ns"]) > LIMITS["ttl_s"]:
            raise ValueError("Collection exceeded evidence TTL")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--check", action="store_true")
    modes.add_argument("--collect", action="store_true")
    parser.add_argument("--port", type=int, choices=(8080, 8081))
    parser.add_argument("--isolated", action="store_true",
                        help="Confirm no other tests or matching lab traffic during capture")
    args = parser.parse_args()
    if args.collect and (args.port is None or not args.isolated):
        parser.error("--collect requires --port and --isolated")
    if args.check and (args.port is not None or args.isolated):
        parser.error("--check does not take --port or --isolated")
    if os.geteuid() == 0:
        parser.error("Run as the lab operator after sudo -v, not with sudo python3")
    os.umask(0o077)
    root = Path.home() / ".local/state/ntip/traffic-filtering"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.is_symlink() or root.stat().st_uid != os.geteuid() or root.stat().st_mode & 0o077:
        parser.error("Private state directory has unexpected ownership/mode")
    with (root / "operation.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("STOP: another collection or experiment holds the operation lock", file=sys.stderr)
            return 1
        mode = "check" if args.check else "collect"
        run_id = "tf-" + mode + "-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:12]
        folder = root / "runs" / run_id
        folder.mkdir(mode=0o700, parents=True, exist_ok=False)
        repo = Path(__file__).resolve().parents[2]
        collector = Collector(repo, folder, mode, args.port, args.isolated)
        exit_code = 0
        try:
            collector.prepare()
            if args.collect:
                collector.collect()
            collector.bundle["status"] = "check_passed" if args.check else "evidence_collected"
        except KeyboardInterrupt:
            collector.bundle["status"] = "aborted"
            collector.bundle["issues"].append("operator_interrupt")
            exit_code = 130
        except (ValueError, KeyError, IndexError, OSError, subprocess.SubprocessError) as error:
            collector.bundle["status"] = "collection_failed"
            collector.bundle["issues"].append(str(error))
            exit_code = 1
        finally:
            collector.bundle.update(ended_utc=utc_now(), ended_ns=time.monotonic_ns())
            collector.save()
        path = folder / "capsule.json"
        (folder / "capsule.sha256").write_text(f"{digest(path.read_bytes())}  capsule.json\n")
        print("STATUS:", collector.bundle["status"])
        print("CAPSULE:", path)
        if args.collect:
            print("REMOTE ATTEMPTS:", len(collector.bundle["attempts"]), "of 3")
            for attempt in collector.bundle["attempts"]:
                if "http" not in attempt:
                    continue
                probe = collector.lookup(attempt["probe_record"])
                print(f"ATTEMPT {attempt['number']}: HTTP={attempt['http']['status']} "
                      f"exit={probe['returncode']} marker={attempt['http']['marker_matches']}")
                for identity, delta in attempt.get("deltas", {}).items():
                    definition = parse_flows(collector.lookup(attempt["before"]["flows"])["stdout"])[identity]["definition"]
                    print(f"  cookie={definition.get('cookie')} priority={definition.get('priority')} "
                          f"actions={definition['actions']} delta_packets={delta['n_packets']}")
        for issue in collector.bundle["issues"]:
            print("ISSUE:", issue)
        return exit_code


if __name__ == "__main__":
    sys.exit(main())
