"""Default Block All IN is the WAN unhandled deny. Outbound deny stays off."""


def _rule(database, name):
    return next(rule for rule in database.get_rules() if rule["name"] == name)


def test_inbound_deny_installs_and_outbound_stays_off(fresh_db, monkeypatch):
    monkeypatch.setattr("core.rules_engine.database", fresh_db)
    from core import rules_engine

    inbound = _rule(fresh_db, "Default Block All IN")
    names = [rule["name"] for rule in fresh_db.get_rules()]
    outbound = {
        "name": "Default Block All OUT",
        "enabled": 1,
        "action": "BLOCK",
        "direction": "OUT",
        "priority": 9999,
        "local_ip": "",
        "remote_ip": "",
        "local_port": "",
        "remote_port": "",
    }
    assert "Default Block All OUT" not in names
    outgoing_rows = [rule for rule in fresh_db.get_rules() if rule["name"] == "Outgoing"]
    assert len(outgoing_rows) == 1
    outgoing = outgoing_rows[0]
    assert outgoing["action"] == "ALLOW"
    assert rules_engine._is_outgoing_policy(outgoing)
    assert rules_engine._should_install(outgoing)
    assert rules_engine._is_wan_unhandled_deny(inbound)
    assert rules_engine._should_install(inbound)
    assert not rules_engine._should_install(outbound)
    assert not rules_engine._should_install(_rule(fresh_db, "Allow DNS Out"))
    assert rules_engine._should_install(_rule(fresh_db, "Block SSH from WAN"))
    assert "WAN" in inbound["description"]


def test_disabled_inbound_deny_is_not_installed(fresh_db, monkeypatch):
    monkeypatch.setattr("core.rules_engine.database", fresh_db)
    from core import rules_engine

    inbound = _rule(fresh_db, "Default Block All IN")
    inbound["enabled"] = 0
    assert not rules_engine._should_install(inbound)


def test_wan_drop_closes_management_and_keeps_vpn():
    from core.rules_engine import wan_keep_args, wan_unhandled_drop_args

    kept = " ".join(
        " ".join(args)
        for args in wan_keep_args("ens1", ["94.71.89.93"], ssl_ports=[1194], wg_ports=[51820])
    )
    drop = " ".join(wan_unhandled_drop_args("ens1", 9))
    assert "-i ens1 -p udp --dport 1194" in kept
    assert "-i ens1 -p tcp --dport 1194" in kept
    assert "-i ens1 -p udp --dport 51820" in kept
    assert "-s 94.71.89.93" in kept
    assert "500,4500" in kept
    for port in ("22", "80", "443", "8080", "8888"):
        assert port not in kept
        assert port not in drop
    assert drop == (
        "-A FGUARD_RULES_IN -i ens1 -m comment --comment fguard_9 -j DROP"
    )


def test_wan_keep_uses_custom_ssl_and_wg_ports(fresh_db, monkeypatch):
    monkeypatch.setattr("core.rules_engine.database", fresh_db)
    from core import rules_engine

    fresh_db.save_ssl_vpn_config(enabled=1, port=1195, status="Running")
    fresh_db.add_bov_tunnel(
        "SiteB", "WireGuard", "203.0.113.20", "10.30.0.0/24",
        wg_port=51821, enabled=1,
    )
    ssl_ports, wg_ports = rules_engine.vpn_inbound_ports()
    assert 1195 in ssl_ports
    assert 51821 in wg_ports
    kept = " ".join(" ".join(args) for args in rules_engine.wan_keep_args("eth0", []))
    assert "--dport 1195" in kept
    assert "--dport 51821" in kept


def test_outgoing_policy_allows_private_networks_then_drops():
    from core.rules_engine import forward_policy_args, _hidden_lan_wan_accept

    enabled = forward_policy_args("eth0", True)
    flat = [" ".join(rule) for rule in enabled]
    assert flat[0].endswith("ESTABLISHED,RELATED -j ACCEPT")
    assert "DNAT -j ACCEPT" in flat[1]
    assert any(rule.endswith("-i tun+ -j ACCEPT") for rule in flat)
    assert any(rule.endswith("-o wg+ -j ACCEPT") for rule in flat)
    assert any("fguard_outgoing" in rule and "-s 10.0.0.0/8" in rule and "-o eth0" in rule for rule in flat)
    assert flat[-1].endswith("fguard_unhandled -j DROP")
    disabled = [" ".join(rule) for rule in forward_policy_args("eth0", False)]
    assert not any("fguard_outgoing" in rule for rule in disabled)
    assert disabled[-1].endswith("fguard_unhandled -j DROP")
    assert _hidden_lan_wan_accept("-A FGUARD_FORWARD -i eth1 -o eth0 -j ACCEPT", "eth0")
    assert not _hidden_lan_wan_accept("-A FORWARD -i tun0 -o eth0 -j ACCEPT", "eth0")
    assert not _hidden_lan_wan_accept("-A FORWARD -i eth1 -o eth0 -p tcp -j ACCEPT", "eth0")


def test_allowed_country_returns_to_policy():
    from core.geoblock import wan_input_rules

    lines = wan_input_rules(
        "ens1", ["1.2.3.4"], "geo_allowed", ssl_ports=[1194], wg_ports=[51820]
    )
    country = next(line for line in lines if "match-set" in line)
    vpn = next(i for i, line in enumerate(lines) if "--dport 1194" in line)
    assert country.endswith("-j RETURN")
    assert " -j ACCEPT" not in country
    assert vpn < lines.index(country)
    assert lines[-1] == "-i ens1 -j DROP"
    assert any("--dport 51820 -j ACCEPT" in line for line in lines)
    assert any(line.endswith("-s 1.2.3.4 -j ACCEPT") for line in lines)
