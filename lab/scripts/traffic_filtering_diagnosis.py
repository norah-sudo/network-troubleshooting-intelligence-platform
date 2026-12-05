#!/usr/bin/env python3
"""Validate a saved evidence capsule before applying the traffic-filtering rules.

Default evaluation uses the current clock and checks the current local OVS
identity and installed helpers. Explicit historical/controlled-clock modes do
not claim a live diagnosis. No HTTP requests or configuration writes occur here.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

from traffic_filtering_collector import (
    LIMITS, OBSERVER, PROBER, POLICY_SHA256, RUNTIME_CODE, canonical,
    check_counter_window, digest, elapsed, parse_context, parse_flows,
    parse_http, parse_listeners, trusted_helpers,
)
from traffic_filtering_rules import assess

COLLECTOR_SHA256 = "48225c1ff308f86c9c51630a7992c2d1d7b9b48baf033deb91ce538f6af63f4f"
APPROVED_POLICY = {
    "schema_version": 1, "policy_id": "hr1-hr2-http", "policy_version": 1,
    "scope": {"source_ip": "192.168.10.11", "destination_ip": "192.168.10.12",
              "ip_version": 4, "protocol": "tcp", "vlan_id": 10},
    "observation_point": {"bridge": "sw2", "ingress_port": "sw2p1",
                          "table": 0, "direction": "forward"},
    "rules": [{"destination_port": 8080, "expected_action": "allow"},
              {"destination_port": 8081, "expected_action": "deny"}],
    "unlisted_traffic": "preserve",
}
OPERATIONS = {"observer": {"runtime", "sw2-flows", "sw2-ports", "sw2-vlans", "hr2-tcp"},
              "prober": {"hr1-8080", "hr1-8081", "hr2-8080", "hr2-8081"}}


class InvalidEvidence(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise InvalidEvidence(message)


def timestamp(value):
    result = datetime.fromisoformat(value)
    require(result.tzinfo is not None, "Timestamp has no timezone")
    return result.astimezone(timezone.utc)


def unsigned(value):
    require(type(value) is int and value >= 0, "Invalid integer timestamp or identity")
    return value


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON field: " + key)
        result[key] = value
    return result


def strict_json(data):
    def bad_constant(value):
        raise InvalidEvidence("Non-finite JSON value: " + value)
    return json.loads(data, object_pairs_hook=unique_object, parse_constant=bad_constant)


def command_for(role, operation):
    require(role in OPERATIONS and operation in OPERATIONS[role], "Unapproved evidence operation")
    prefix = ["/usr/bin/sudo", "-n", "-H", "-u", "ntip-" + role, "--"]
    if role == "observer" and operation == "runtime":
        return prefix + ["/usr/bin/python3", "-I", "-c", RUNTIME_CODE]
    return prefix + ["/usr/bin/sudo", "-n", OBSERVER if role == "observer" else PROBER, operation]


class EvidenceGate:
    def __init__(self, bundle, evaluated_at):
        self.bundle, self.at = bundle, evaluated_at
        self.records, self.used, self.visited, self.flow_records = {}, set(), [], []
        self.runtime_identity, self.definition_ids = None, None
        self.origins = {}

    def metadata(self):
        b = self.bundle
        require(type(b) is dict and type(b["schema_version"]) is int and b["schema_version"] == 1,
                "Unsupported or missing capsule schema")
        require(b["kind"] == "evidence_collection" and b["status"] == "evidence_collected",
                "Collection is incomplete or is only a setup check")
        require(b["lab"] == "ospftest" and b["issues"] == [], "Wrong lab or collection issues")
        require(b["formal_validation_run"] is False, "Unexpected capsule bookkeeping")
        require(type(b["port"]) is int and b["port"] in (8080, 8081), "Unexpected target port")
        self.port = b["port"]
        require(canonical(b["limits"]) == canonical(LIMITS), "Evidence limits differ from the approved limits")
        require(isinstance(b["run_id"], str) and b["run_id"].startswith("tf-collect-"), "Missing collection identifier")
        self.start, self.end = timestamp(b["started_utc"]), timestamp(b["ended_utc"])
        self.start_ns, self.end_ns = unsigned(b["started_ns"]), unsigned(b["ended_ns"])
        require(self.start <= self.end and self.start_ns <= self.end_ns, "Collection time runs backwards")
        self.age = (self.at - self.start).total_seconds()
        require(self.at >= self.end, "Evaluation predates the end of collection")
        require(0 <= self.age <= LIMITS["ttl_s"], "Evidence is stale: source age exceeds 120 seconds")
        require(elapsed(self.end_ns, self.start_ns) <= LIMITS["ttl_s"], "Collection exceeded its time limit")
        require(abs((self.end - self.start).total_seconds() - elapsed(self.end_ns, self.start_ns)) <= .5,
                "Wall clock and monotonic collection times disagree")
        require(b["policy"]["sha256"] == POLICY_SHA256
                and canonical(b["policy"]["content"]) == canonical(APPROVED_POLICY),
                "Policy content or fingerprint differs from the approved policy")
        require(re.fullmatch(r"[0-9a-f]{40}", b["code"]["git_head"]) is not None,
                "Missing code reference")
        require(b["code"]["collector_sha256"] == COLLECTOR_SHA256, "Collector version has not been approved")
        require(isinstance(b["code"]["python"], str) and bool(b["code"]["python"].strip()),
                "Missing collector Python version")
        require(type(b["isolation"]["operator_confirmed"]) is bool
                and b["isolation"]["automatic_isolation_proven"] is False,
                "Missing or misleading isolation declaration")
        helpers = b["helpers"]
        require(set(helpers) == {"ntip_observe.sh", "ntip_probe.sh"}, "Missing helper verification")
        for name, path in (("ntip_observe.sh", OBSERVER), ("ntip_probe.sh", PROBER)):
            item = helpers[name]
            require(re.fullmatch(r"[0-9a-f]{64}", item["source_sha256"]) is not None
                    and item["source_sha256"] == item["installed_sha256"]
                    and item["owner"] == "root:root" and item["mode"] == "0755"
                    and item["path"] == path, "Helper identity or installed/source bytes disagree")
        for name in ("ntip-observer", "ntip-prober"):
            account = b["accounts"][name]
            require(unsigned(account["uid"]) > 0 and unsigned(account["gid"]) > 0
                    and account["groups"] == [account["gid"]], "Unexpected evidence-account privileges")

    def index_records(self):
        previous_end = self.start_ns
        require(type(self.bundle["records"]) is list, "Missing raw records")
        for record in self.bundle["records"]:
            key = record["id"]
            require(isinstance(key, str) and re.fullmatch(r"r[0-9]{4,}", key) is not None
                    and key not in self.records, "Duplicate or invalid evidence-record identifier")
            require(record["error"] is None and type(record["returncode"]) is int,
                    "Evidence command failed, timed out, or was interrupted")
            require(type(record["stdout"]) is str and type(record["stderr"]) is str, "Raw command output is missing")
            start, end = unsigned(record["started_ns"]), unsigned(record["ended_ns"])
            require(previous_end <= start <= end <= self.end_ns, "Evidence order or command interval is inconsistent")
            previous_end = end
            for edge in ("started", "ended"):
                wall = (timestamp(record[edge + "_utc"]) - self.start).total_seconds()
                mono = elapsed(record[edge + "_ns"], self.start_ns)
                require(abs(wall - mono) <= .5, "Wall clock changed between evidence records")
            require(record["argv"] == command_for(record["role"], record["operation"]),
                    "Evidence came from an unexpected command or identity")
            self.records[key] = record

    def take(self, key, role, operation):
        require(key in self.records and key not in self.used, "Required raw record is missing or reused")
        record = self.records[key]
        require(record["role"] == role and record["operation"] == operation, "Evidence reference has the wrong channel")
        require(role == "prober" or record["returncode"] == 0, "Passive evidence command failed")
        self.used.add(key)
        self.visited.append(key)
        return record

    def runtime(self, key):
        record = self.take(key, "observer", "runtime")
        data = strict_json(record["stdout"])
        require(set(data) == {"boot_id", "pid", "start_ticks", "reader_uid", "reader_gid"},
                "Incomplete OVS runtime identity")
        require(type(data["boot_id"]) is str, "Invalid OVS boot identifier")
        uuid.UUID(data["boot_id"])
        require(unsigned(data["pid"]) > 0, "Invalid OVS PID")
        unsigned(data["start_ticks"])
        account = self.bundle["accounts"]["ntip-observer"]
        unsigned(data["reader_uid"])
        unsigned(data["reader_gid"])
        require(data["reader_uid"] == account["uid"] and data["reader_gid"] == account["gid"],
                "OVS identity was not read as the observer")
        if self.runtime_identity is None:
            self.runtime_identity = data
        require(data == self.runtime_identity == self.bundle["ovs_identity"], "OVS restarted during collection")
        return record

    def snapshot(self, reference):
        self.runtime(reference["runtime_before"])
        record = self.take(reference["flows"], "observer", "sw2-flows")
        parsed = parse_flows(record["stdout"])
        require(reference["definition_sha256"] == digest(canonical(sorted(parsed))),
                "Flow-definition fingerprint disagrees with raw evidence")
        ids = set(parsed)
        if self.definition_ids is None:
            self.definition_ids = ids
        require(ids == self.definition_ids, "Flow definitions changed during collection")
        if self.flow_records:
            check_counter_window(self.flow_records[-1], record)
        for key, entry in parsed.items():
            lower = record["started_ns"] / 1e9 - entry["duration_s"] - .02
            upper = record["ended_ns"] / 1e9 - entry["duration_s"] + .02
            old_lower, old_upper = self.origins.get(key, (lower, upper))
            self.origins[key] = (max(lower, old_lower), min(upper, old_upper))
            require(self.origins[key][0] <= self.origins[key][1], "Flow installation time changed")
        self.flow_records.append(record)
        last = self.runtime(reference["runtime_after"])
        return record, last

    def context(self, reference):
        ports = self.take(reference["ports_record"], "observer", "sw2-ports")
        vlans = self.take(reference["vlans_record"], "observer", "sw2-vlans")
        parsed = parse_context(ports["stdout"], vlans["stdout"])
        require(parsed == reference["parsed"], "Cached port/VLAN context disagrees with raw evidence")
        return parsed

    def local(self, reference):
        tcp = self.take(reference["tcp_record"], "observer", "hr2-tcp")
        probe = self.take(reference["probe_record"], "prober", f"hr2-{self.port}")
        observation = {"http": parse_http(probe, self.port),
                       "listener": parse_listeners(tcp["stdout"], self.port)}
        require(observation["http"]["channel_valid"], "Local HTTP collection channel failed")
        require(observation["http"] == reference["http"] and observation["listener"] == reference["listener"],
                "Cached local-health result disagrees with raw evidence")
        return observation, (tcp, probe)

    def validate(self):
        self.metadata()
        self.index_records()
        b = self.bundle
        context = self.context(b["context_before"])
        self.snapshot(b["initial_snapshot"])
        tcp = self.take(b["listeners_preflight"]["record"], "observer", "hr2-tcp")
        for port in (8080, 8081):
            require(parse_listeners(tcp["stdout"], port) == b["listeners_preflight"][str(port)],
                    "Listener preflight disagrees with raw evidence")
        local_before, pre_records = self.local(b["local_before"])
        attempts = b["attempts"]
        require(type(attempts) is list and len(attempts) == 3, "Three remote attempts are required")
        remote, windows, probe_records, previous_after = [], [], [], None
        for number, attempt in enumerate(attempts, 1):
            require(type(attempt["number"]) is int and attempt["number"] == number, "Attempt order is invalid")
            before, _ = self.snapshot(attempt["before"])
            if previous_after is not None:
                start = self.records[attempt["before"]["runtime_before"]]["started_ns"]
                require(elapsed(start, previous_after["ended_ns"]) >= LIMITS["pause_s"],
                        "Inter-attempt pause is shorter than declared")
            probe = self.take(attempt["probe_record"], "prober", f"hr1-{self.port}")
            result = parse_http(probe, self.port)
            require(result["channel_valid"] and result == attempt["http"],
                    "Remote HTTP channel or cached HTTP result is invalid")
            require(0 <= elapsed(probe["started_ns"], before["ended_ns"]) <= LIMITS["before_s"],
                    "Before-flow snapshot is outside its freshness window")
            require(type(attempt["after_polls"]) is list and len(attempt["after_polls"]) > 0,
                    "After-flow snapshot is missing")
            for reference in attempt["after_polls"]:
                after, previous_after = self.snapshot(reference)
                require(0 <= elapsed(previous_after["ended_ns"], probe["ended_ns"]) <= LIMITS["after_s"],
                        "After-flow snapshot is outside its freshness window")
            require(attempt["after"] == attempt["after_polls"][-1], "Selected after-snapshot is not the final poll")
            deltas = check_counter_window(before, after)
            require(deltas == attempt["deltas"], "Cached counter deltas disagree with raw evidence")
            windows.append({key: value["n_packets"] for key, value in deltas.items()})
            remote.append(result)
            probe_records.append(probe)
        local_after, post_records = self.local(b["local_after"])
        require(self.context(b["context_after"]) == context, "Port/VLAN context changed")
        self.snapshot(b["final_snapshot"])
        for record in pre_records:
            require(0 <= elapsed(probe_records[0]["started_ns"], record["started_ns"]) <= LIMITS["local_s"],
                    "Local precheck is outside its freshness window")
        for record in post_records:
            require(0 <= elapsed(record["ended_ns"], probe_records[-1]["ended_ns"]) <= LIMITS["local_s"],
                    "Local postcheck is outside its freshness window")
        require(self.visited == [record["id"] for record in b["records"]],
                "Raw records are missing, unreferenced, or reordered")
        action = next(rule["expected_action"] for rule in APPROVED_POLICY["rules"]
                      if rule["destination_port"] == self.port)
        return {"flow_text": self.flow_records[0]["stdout"], "packet_deltas": windows,
                "port": self.port, "ingress": context["ofports"]["sw2p1"],
                "expected_action": action, "remote": remote,
                "local": [local_before, local_after],
                "isolated": b["isolation"]["operator_confirmed"]}


def evaluate(bundle, *, evaluated_at=None, mode="live", current_runtime=None, current_helpers=None):
    """Pure evaluation; supplied clocks/current-state facts are explicit inputs."""
    result = {"classification": "insufficient_evidence", "subtype": None,
              "reason": None, "evidence_gate": "rejected", "evaluation_mode": mode,
              "evaluated_at": None, "source_age_s": None, "is_live": mode == "live"}
    try:
        require(mode in {"live", "historical", "controlled"}, "Unknown evaluation mode")
        require(mode != "live" or evaluated_at is None,
                "A supplied clock requires historical or controlled evaluation mode")
        require(mode == "live" or evaluated_at is not None,
                "Historical or controlled evaluation requires a declared timestamp")
        at = timestamp(evaluated_at) if evaluated_at is not None else datetime.now(timezone.utc)
        result["evaluated_at"] = at.isoformat()
        gate = EvidenceGate(bundle, at)
        observations = gate.validate()
        result["source_age_s"] = round(gate.age, 6)
        if mode == "live":
            require(type(current_runtime) is dict and all(current_runtime.get(key) == gate.runtime_identity[key]
                    for key in ("boot_id", "pid", "start_ticks")), "Current OVS identity differs or is unavailable")
            require(current_helpers == bundle["helpers"], "Current installed helper verification differs or is unavailable")
        result.update(assess(**observations), evidence_gate="passed")
        result["evidence_record_ids"] = gate.visited
        result["run_id"] = bundle["run_id"]
        result["port"] = bundle["port"]
    except (InvalidEvidence, KeyError, TypeError, ValueError, IndexError, OverflowError) as error:
        result["reason"] = str(error)
    return result


def read_current_runtime():
    pid_file = Path("/run/openvswitch/ovs-vswitchd.pid")
    pid = int(pid_file.read_text().strip())
    raw = Path(f"/proc/{pid}/stat").read_text()
    require(raw.split("(", 1)[1].rsplit(")", 1)[0] == "ovs-vswitchd"
            and int(pid_file.read_text().strip()) == pid, "Current OVS process changed during read")
    return {"boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "pid": pid, "start_ticks": int(raw.rsplit(")", 1)[1].split()[19])}


def load_capsule(path):
    raw = path.read_bytes()
    sidecar = path.with_suffix(".sha256").read_text().split()
    require(sidecar == [hashlib.sha256(raw).hexdigest(), path.name], "Capsule SHA-256 does not match its sidecar")
    return strict_json(raw.decode("utf-8")), digest(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capsule", type=Path)
    clock = parser.add_mutually_exclusive_group()
    clock.add_argument("--at-collection-end", action="store_true", help="Explicit historical review, not a live diagnosis")
    clock.add_argument("--evaluation-time", help="Declared ISO timestamp for controlled evidence-age exercises")
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run as the lab operator, not with sudo python3")
    mode = "historical" if args.at_collection_end else "controlled" if args.evaluation_time else "live"
    source_hash, bundle = None, None
    try:
        bundle, source_hash = load_capsule(args.capsule)
        at = bundle["ended_utc"] if args.at_collection_end else args.evaluation_time
        runtime = read_current_runtime() if mode == "live" else None
        helpers = trusted_helpers(Path(__file__).resolve().parents[2]) if mode == "live" else None
        result = evaluate(bundle, evaluated_at=at, mode=mode, current_runtime=runtime, current_helpers=helpers)
    except (OSError, KeyError, TypeError, ValueError, IndexError, OverflowError, subprocess.SubprocessError) as error:
        result = {"classification": "insufficient_evidence", "subtype": None,
                  "reason": str(error), "evidence_gate": "rejected",
                  "evaluation_mode": mode, "is_live": mode == "live"}
    report = {"schema_version": 1, "created_at": datetime.now(timezone.utc).isoformat(),
              "source_path": str(args.capsule.resolve()), "source_sha256": source_hash,
              "code": {"diagnosis_sha256": digest(Path(__file__).read_bytes()),
                       "rules_sha256": digest(Path(__file__).with_name("traffic_filtering_rules.py").read_bytes())},
              "result": result}
    os.umask(0o077)
    folder = Path.home() / ".local/state/ntip/traffic-filtering/diagnoses"
    try:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(not folder.is_symlink() and folder.stat().st_uid == os.geteuid()
                and not folder.stat().st_mode & 0o077, "Diagnosis directory is not private")
        path = folder / ("diagnosis-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                         + "-" + uuid.uuid4().hex[:12] + ".json")
        with path.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2, ensure_ascii=False, allow_nan=False)
            stream.write("\n")
    except (OSError, ValueError) as error:
        print("REPORT SAVE FAILED:", error, file=sys.stderr)
        return 1
    print("MODE:", mode)
    print("CLASSIFICATION:", result["classification"])
    if result.get("subtype"):
        print("SUBTYPE:", result["subtype"])
    print("REASON:", result["reason"])
    print("EVIDENCE GATE:", result["evidence_gate"])
    if "successes" in result:
        print("REMOTE SUCCESSES:", result["successes"], "of 3")
    if result.get("effective_rule"):
        definition = result["effective_rule"]["definition"]
        print("EFFECTIVE RULE:", definition["cookie"], "priority=" + definition["priority"], definition["actions"])
    print("REPORT:", path)
    return 2 if result["classification"] == "insufficient_evidence" else 0


if __name__ == "__main__":
    sys.exit(main())
