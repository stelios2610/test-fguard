from core.network_manager import zone_isolation_forward_rules


def test_optional_like_dmz_blocks_other_internals_both_ways():
    rules = zone_isolation_forward_rules(["eth1", "eth1.10"], ["eth1.20", "eth1.30"])
    assert ("ACCEPT", "eth1", "eth1.10") in rules
    assert ("ACCEPT", "eth1.10", "eth1") in rules
    assert ("DROP", "eth1", "eth1.20") in rules
    assert ("DROP", "eth1.20", "eth1") in rules
    assert ("DROP", "eth1.10", "eth1.20") in rules
    assert ("DROP", "eth1.20", "eth1.10") in rules
    assert ("DROP", "eth1.20", "eth1.30") in rules
    assert ("DROP", "eth1.30", "eth1.20") in rules
    assert not any(
        action == "ACCEPT" and ("eth1.20" in (src, dst) or "eth1.30" in (src, dst))
        for action, src, dst in rules
    )


def test_lan_only_has_no_drops():
    rules = zone_isolation_forward_rules(["eth1", "eth1.10"], [])
    assert all(action == "ACCEPT" for action, _, _ in rules)


def test_isolated_input_policy_is_in_source():
    from pathlib import Path
    text = Path("core/network_manager.py").read_text(encoding="utf-8")
    assert "def _apply_zone_input_policy" in text
    assert 'zone in ("DMZ", "OPTIONAL")' in text
    assert '"--dport", "67"' in text
    assert '["INPUT", "-i", iface, "-j", "DROP"]' in text
