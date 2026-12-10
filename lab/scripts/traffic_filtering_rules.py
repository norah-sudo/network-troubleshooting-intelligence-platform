#!/usr/bin/env python3
"""Pure decision logic for previously validated traffic-filtering observations.

This module does not load evidence files or check their age. The evidence gate
must validate raw records, timing, identity, and counters before calling assess.
No commands, network requests, or configuration changes are performed here.
"""
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network

from traffic_filtering_collector import parse_flows


class UnsupportedProfile(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    identity: str
    definition: dict
    priority: int
    ingress: int | None
    vlan: int | None
    source: IPv4Network
    destination: IPv4Network
    port: int | None
    protocol: str
    action: str


def integer(value, lower, upper):
    try:
        result = int(value, 0) if isinstance(value, str) else int(value)
    except (TypeError, ValueError, OverflowError) as error:
        raise UnsupportedProfile("Unsupported numeric flow field") from error
    if not lower <= result <= upper:
        raise UnsupportedProfile("Flow field outside supported range")
    return result


def matching_rules(flows, port, ingress):
    matched = []
    allowed = {"cookie", "table", "priority", "in_port", "dl_vlan", "nw_src",
               "nw_dst", "tp_dst", "protocol", "actions"}
    for identity, entry in flows.items():
        definition = entry["definition"]
        if integer(definition.get("table", "0"), 0, 254) != 0:
            raise UnsupportedProfile("Multiple flow tables are outside the model")
        protocols = definition["protocol"]
        if len(protocols) == 1 and protocols[0] in {"arp", "icmp", "udp", "ipv6", "tcp6", "udp6", "icmp6"}:
            continue
        in_port = (integer(definition["in_port"], 1, 65535)
                   if "in_port" in definition else None)
        vlan = (integer(definition["dl_vlan"], 0, 65535)
                if "dl_vlan" in definition else None)
        destination_port = (integer(definition["tp_dst"], 0, 65535)
                            if "tp_dst" in definition else None)
        if ((in_port is not None and in_port != ingress)
                or (vlan is not None and vlan != 10)
                or (destination_port is not None and destination_port != port)):
            continue
        try:
            source = IPv4Network(definition.get("nw_src", "0.0.0.0/0"), strict=False)
            destination = IPv4Network(definition.get("nw_dst", "0.0.0.0/0"), strict=False)
        except (TypeError, ValueError) as error:
            raise UnsupportedProfile("Unsupported network match") from error
        if (IPv4Address("192.168.10.11") not in source
                or IPv4Address("192.168.10.12") not in destination):
            continue
        if set(definition) - allowed:
            raise UnsupportedProfile("Potentially relevant flow uses unsupported fields")
        if protocols not in ([], ["ip"], ["tcp"]):
            raise UnsupportedProfile("Potentially relevant protocol is unsupported")
        if not protocols and any(key in definition for key in ("nw_src", "nw_dst", "tp_dst")):
            raise UnsupportedProfile("Missing flow protocol prerequisite")
        if "tp_dst" in definition and protocols != ["tcp"]:
            raise UnsupportedProfile("TCP port match lacks TCP prerequisite")
        action = definition["actions"]
        if action not in {"NORMAL", "drop"}:
            raise UnsupportedProfile("Potentially relevant action is unsupported")
        integer(definition["cookie"], 0, 2**64 - 1)
        if "priority" not in definition:
            raise UnsupportedProfile("An explicit flow priority is required by this model")
        priority = integer(definition["priority"], 0, 65535)
        matched.append(Rule(identity, definition, priority, in_port, vlan,
                            source, destination, destination_port,
                            protocols[0] if protocols else "any", action))
    priorities = [rule.priority for rule in matched]
    if len(priorities) != len(set(priorities)):
        raise UnsupportedProfile("Overlapping equal-priority rules are unsupported")
    return sorted(matched, key=lambda rule: rule.priority, reverse=True)


def strictly_covers(broader, narrower):
    """Prove full permit-match coverage, not only a match on our one tuple."""
    rank = {"any": 0, "ip": 1, "tcp": 2}
    if rank[broader.protocol] > rank[narrower.protocol]:
        return False
    for key in ("ingress", "vlan", "port"):
        value = getattr(broader, key)
        if value is not None and value != getattr(narrower, key):
            return False
    if (not narrower.source.subnet_of(broader.source)
            or not narrower.destination.subnet_of(broader.destination)):
        return False
    keys = ("protocol", "ingress", "vlan", "port", "source", "destination")
    return any(getattr(broader, key) != getattr(narrower, key) for key in keys)


def assess(*, flow_text, packet_deltas, port, ingress, expected_action,
           remote, local, isolated):
    """Assess normalized observations AFTER the evidence gate has passed.

packet_deltas contains three maps {flow_identity: packet_delta}; remote has three
parse_http results; local has two {http, listener} results. This function's return
alone never establishes that a file is fresh, complete, or a live diagnosis.
"""
    result = {"classification": "unclassified", "subtype": None, "reason": None,
              "expected_action": expected_action, "effective_rule": None,
              "successes": None, "attempts": 3, "policy_mismatch_observed": False}

    def answer(classification, reason, subtype=None):
        return dict(result, classification=classification, reason=reason, subtype=subtype)

    try:
        if (not isinstance(flow_text, str) or port not in (8080, 8081)
                or expected_action not in ("allow", "deny")
                or type(ingress) is not int or not 0 < ingress < 65280
                or len(remote) != 3 or len(local) != 2 or len(packet_deltas) != 3):
            return answer("insufficient_evidence", "Missing or invalid decision inputs")
        flows = parse_flows(flow_text)
        for window in packet_deltas:
            if set(window) != set(flows) or any(type(n) is not int or n < 0 for n in window.values()):
                return answer("insufficient_evidence", "Missing or invalid packet deltas")
        if any(p["channel_valid"] is not True for p in remote):
            return answer("insufficient_evidence", "Remote evidence channel failed")
        if any(p["http"]["channel_valid"] is not True for p in local):
            return answer("insufficient_evidence", "Local evidence channel failed")
        successes = sum(p["success"] is True for p in remote)
        result["successes"] = successes
        result["policy_mismatch_observed"] = expected_action == "deny" and successes > 0
        rules = matching_rules(flows, port, ingress)
        if not rules:
            return answer("unclassified", "No explicit matching rule in the supported model")
        winner = rules[0]
        result["effective_rule"] = {"identity": winner.identity, "priority": winner.priority,
                                    "definition": winner.definition}
        network_failure = all(p["network_failure"] is True for p in remote)
        healthy = all(p["http"]["success"] is True and p["listener"]["data_listener"] is True
                      for p in local)
        service_down = all(p["http"]["network_failure"] is True
                           and p["listener"]["data_listener"] is False for p in local)
        if successes in (1, 2):
            return answer("unclassified", "Mixed remote request outcomes")
        if successes == 3:
            if expected_action == "deny":
                return answer("unclassified", "Observed access violates the intended deny policy")
            if winner.action == "NORMAL" and healthy:
                return answer("allowed_expected", "Three successful requests; effective permit; healthy local service")
            return answer("unclassified", "Successful requests conflict with other observations")
        if not network_failure:
            return answer("unclassified", "HTTP responses or markers do not establish a network block")
        if service_down:
            if winner.action == "drop":
                return answer("unclassified", "Service failure and effective filtering coexist")
            if expected_action == "allow":
                return answer("service_unavailable", "Local listener absent and local requests fail; no effective forward drop")
            return answer("unclassified", "Local service is down without evidence of the intended policy block")
        if not healthy:
            return answer("unclassified", "Local service observations are incomplete or unstable")
        if winner.action != "drop":
            return answer("unclassified", "Remote failure without an effective forward drop")
        hits = [window[winner.identity] for window in packet_deltas]
        if not all(value > 0 for value in hits):
            return answer("unclassified", "No current drop-counter increase in every attempt window")
        if isolated is not True:
            return answer("unclassified", "Matching-traffic isolation was not confirmed")
        if expected_action == "deny":
            return answer("expected_policy_block", "Healthy local service; three failures; effective intended drop has fresh hits")
        shadowing = any(rule.action == "NORMAL" and strictly_covers(winner, rule) for rule in rules[1:])
        return answer("unintended_block", "Healthy local service; three failures; effective drop contradicts allow policy",
                      "shadowing" if shadowing else None)
    except UnsupportedProfile as error:
        return answer("unclassified", str(error))
    except (KeyError, TypeError, ValueError, IndexError, OverflowError) as error:
        return answer("insufficient_evidence", "Malformed decision input: " + str(error))
