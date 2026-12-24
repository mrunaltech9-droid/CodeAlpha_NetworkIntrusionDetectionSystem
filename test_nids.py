"""Tests: demo traffic must trigger every detection rule.
Run: python test_nids.py"""
from nids import NIDS, demo_traffic


def test_demo_triggers_all_rules():
    ids = NIDS()
    for packet in demo_traffic():
        ids.inspect(packet)
    rules = {a["rule"] for a in ids.alerts}
    expected = {"Port scan detected", "Possible SYN flood", "ICMP flood detected",
                "Suspicious port", "Malicious payload signature"}
    assert expected <= rules, f"missing: {expected - rules}"
    assert "203.0.113.66" in ids.blocklist()
    print(f"All rules fired. {len(ids.alerts)} alerts, blocklist: {ids.blocklist()}")


if __name__ == "__main__":
    test_demo_triggers_all_rules()
    print("Test passed.")
