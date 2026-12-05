"""Offline rule-decision checks; no lab commands or HTTP requests."""
import unittest

from traffic_filtering_collector import parse_flows, parse_http
from traffic_filtering_rules import assess


def flow(cookie, priority, action, port=8080, source="192.168.10.11", ingress=1,
         destination="192.168.10.12", protocol="tcp", extra="", table=0):
    match = f"{protocol},in_port={ingress},dl_vlan=10,nw_src={source},nw_dst={destination}"
    if port is not None:
        match += f",tp_dst={port}"
    return (f"cookie={cookie}, duration=1000s, table={table}, n_packets=100, "
            f"n_bytes=6400, priority={priority},{match}{extra} actions={action}\n")


def probe(port=8080, success=True, code=28):
    raw = {"stdout": (f"NTIP-HTTP-{port}\n\nNTIP_HTTP_STATUS=200\n" if success
                      else "\nNTIP_HTTP_STATUS=000\n"),
           "returncode": 0 if success else code, "error": None}
    return parse_http(raw, port)


def case(port=8080, extra="", hit_cookie="0x1", success=True, healthy=True, ingress=1):
    text = "cookie=0x0, duration=1000s, table=0, n_packets=100, n_bytes=6400, priority=0 actions=NORMAL\n"
    text += flow("0x1", 200, "NORMAL", ingress=ingress)
    text += flow("0x2", 200, "drop", port=8081, ingress=ingress)
    text += extra
    parsed = parse_flows(text)
    windows = [{identity: 1 if entry["definition"]["cookie"] == hit_cookie else 0
                for identity, entry in parsed.items()} for _ in range(3)]
    local = [{"http": probe(port, healthy, code=7),
              "listener": {"data_listener": healthy}} for _ in range(2)]
    return {"flow_text": text, "packet_deltas": windows, "port": port,
            "ingress": ingress, "expected_action": "allow" if port == 8080 else "deny",
            "remote": [probe(port, success) for _ in range(3)], "local": local,
            "isolated": True}


class RuleDecisionTests(unittest.TestCase):
    def assert_classification(self, inputs, name, subtype=None):
        result = assess(**inputs)
        self.assertEqual(result["classification"], name, result)
        self.assertEqual(result["subtype"], subtype, result)
        return result

    def test_allowed_expected(self):
        result = self.assert_classification(case(), "allowed_expected")
        self.assertEqual(result["effective_rule"]["definition"]["cookie"], "0x1")

    def test_expected_policy_block(self):
        self.assert_classification(case(8081, hit_cookie="0x2", success=False), "expected_policy_block")

    def test_specific_unintended_block(self):
        extra = flow("0x3", 300, "drop")
        self.assert_classification(case(extra=extra, hit_cookie="0x3", success=False), "unintended_block")

    def test_lower_priority_drop_is_not_accused(self):
        inputs = case(extra=flow("0x3", 100, "drop"))
        result = self.assert_classification(inputs, "allowed_expected")
        self.assertEqual(result["effective_rule"]["priority"], 200)

    def test_broader_drop_shadows_permit(self):
        extra = flow("0x3", 300, "drop", port=None, source="192.168.10.0/24")
        self.assert_classification(case(extra=extra, hit_cookie="0x3", success=False),
                                   "unintended_block", "shadowing")

    def test_partial_overlap_is_not_full_shadowing(self):
        inputs = case(extra=flow("0x3", 300, "drop", port=None), hit_cookie="0x3", success=False)
        inputs["flow_text"] = inputs["flow_text"].replace(
            "priority=200,tcp,in_port=1,dl_vlan=10,nw_src=192.168.10.11",
            "priority=200,tcp,in_port=1,dl_vlan=10,nw_src=192.168.10.0/24")
        parsed = parse_flows(inputs["flow_text"])
        inputs["packet_deltas"] = [{key: int(value["definition"]["cookie"] == "0x3")
                                    for key, value in parsed.items()} for _ in range(3)]
        self.assert_classification(inputs, "unintended_block")

    def test_service_unavailable(self):
        inputs = case(success=False, healthy=False)
        inputs["remote"] = [probe(success=False, code=7) for _ in range(3)]
        self.assert_classification(inputs, "service_unavailable")

    def test_service_failure_and_filtering_remain_unclassified(self):
        inputs = case(extra=flow("0x3", 300, "drop"), hit_cookie="0x3", success=False, healthy=False)
        self.assert_classification(inputs, "unclassified")

    def test_timeout_without_forward_drop_is_unclassified(self):
        self.assert_classification(case(success=False), "unclassified")

    def test_historical_nonzero_drop_counter_is_not_current_proof(self):
        inputs = case(extra=flow("0x3", 300, "drop"), hit_cookie="none", success=False)
        result = self.assert_classification(inputs, "unclassified")
        self.assertIn("current drop-counter", result["reason"])

    def test_each_attempt_requires_its_own_drop_delta(self):
        inputs = case(8081, hit_cookie="0x2", success=False)
        identity = next(key for key, value in parse_flows(inputs["flow_text"]).items()
                        if value["definition"]["cookie"] == "0x2")
        inputs["packet_deltas"][1][identity] = 0
        self.assert_classification(inputs, "unclassified")

    def test_missing_counter_window_is_insufficient(self):
        inputs = case()
        inputs["packet_deltas"].pop()
        self.assert_classification(inputs, "insufficient_evidence")

    def test_negative_counter_delta_is_insufficient(self):
        inputs = case()
        inputs["packet_deltas"][0][next(iter(inputs["packet_deltas"][0]))] = -1
        self.assert_classification(inputs, "insufficient_evidence")

    def test_equal_priority_does_not_use_specificity(self):
        self.assert_classification(case(extra=flow("0x3", 200, "drop")), "unclassified")

    def test_mixed_http_outcomes_are_unclassified(self):
        inputs = case()
        inputs["remote"][1] = probe(success=False)
        self.assert_classification(inputs, "unclassified")

    def test_denied_port_reachable_is_policy_mismatch(self):
        result = self.assert_classification(case(8081), "unclassified")
        self.assertTrue(result["policy_mismatch_observed"])

    def test_wrong_response_marker_is_not_a_network_block(self):
        inputs = case(extra=flow("0x3", 300, "drop"), hit_cookie="0x3", success=False)
        bad = parse_http({"stdout": "wrong\n\nNTIP_HTTP_STATUS=200\n", "returncode": 0, "error": None}, 8080)
        inputs["remote"] = [bad] * 3
        self.assert_classification(inputs, "unclassified")

    def test_failed_collection_channel_is_insufficient(self):
        inputs = case()
        inputs["remote"][0]["channel_valid"] = False
        self.assert_classification(inputs, "insufficient_evidence")

    def test_reverse_direction_fixture_is_not_forward_attribution(self):
        reverse = flow("0x3", 300, "drop", port=None, ingress=2,
                       source="192.168.10.12", destination="192.168.10.11", extra=",tp_src=8080")
        self.assert_classification(case(extra=reverse, hit_cookie="0x3", success=False), "unclassified")

    def test_unsupported_relevant_action_is_unclassified(self):
        extra = flow("0x3", 300, "resubmit(,1)")
        self.assert_classification(case(extra=extra), "unclassified")

    def test_unrelated_udp_flow_does_not_break_supported_tcp(self):
        extra = flow("0x3", 300, "group:1", port=None, protocol="udp")
        self.assert_classification(case(extra=extra), "allowed_expected")

    def test_multitable_profile_is_unclassified(self):
        self.assert_classification(case(extra=flow("0x3", 300, "drop", table=1)), "unclassified")

    def test_uncaptured_source_port_constraint_is_unclassified(self):
        self.assert_classification(case(extra=flow("0x3", 300, "drop", extra=",tp_src=12345")), "unclassified")

    def test_unconfirmed_isolation_prevents_block_attribution(self):
        inputs = case(8081, hit_cookie="0x2", success=False)
        inputs["isolated"] = False
        self.assert_classification(inputs, "unclassified")

    def test_discovered_ingress_port_is_used(self):
        self.assert_classification(case(ingress=7), "allowed_expected")

    def test_changing_local_health_is_unclassified(self):
        inputs = case()
        inputs["local"][1] = {"http": probe(success=False, code=7), "listener": {"data_listener": False}}
        self.assert_classification(inputs, "unclassified")


if __name__ == "__main__":
    unittest.main()
