from datetime import datetime

from core.parity import (
    boot_restore_plan, build_policy, expand_rule, feed_cap, ipset_restore_lines,
    parse_ip_network_list, parse_rule_hits, render_proto_rules, rsync_excludes,
    sanitize_policy, schedule_allows, top_talkers, rewrite_signatures,
)
from core.traffic_security import nfqueue_rules


def test_schedules_groups_and_vlan_scope_stay_selective():
    monday = datetime(2026, 11, 23, 10, 0)
    sunday = datetime(2026, 11, 22, 10, 0)
    assert schedule_allows("", monday)
    assert schedule_allows("mon,tue,wed,thu,fri 09:00-17:00", monday)
    assert not schedule_allows("mon,tue,wed,thu,fri 09:00-17:00", sunday)
    copies = expand_rule(
        {"local_ip": "@office", "remote_ip": "", "local_port": "", "remote_port": "@web"},
        {"office": {"kind": "address", "values": ["10.1.0.0/24"]}, "web": {"kind": "port", "values": ["80", "443"]}},
    )
    assert {item["remote_port"] for item in copies} == {"80", "443"}
    assert copies[0]["local_ip"] == "10.1.0.0/24"
    hits = parse_rule_hits("12 340 DROP all -- * * 0.0.0.0/0 0.0.0.0/0 /* fguard_7 */")
    assert hits[7] == 12
    vlan = nfqueue_rules(["eth1.10"], "")
    assert vlan[0][:2] == ["-i", "eth1.10"]
    assert "-o" not in vlan[0]


def test_ha_policy_keeps_the_node_password():
    assert "firewall.db" in rsync_excludes(True)
    assert "firewall.db" in rsync_excludes(False)
    assert "updates" in rsync_excludes(True)
    document = sanitize_policy(build_policy(
        [{"id": 1, "name": "web"}],
        [],
        [],
        {
            "ha_full_policy": "1",
            "admin_password_hash": "secret",
            "fleet_token": "tok",
            "traffic_ips_enabled": "1",
            "mail_alerts_enabled": "1",
            "wan_interface": "eth0",
        },
    ))
    assert "admin_password_hash" not in document["settings"]
    assert "wan_interface" not in document["settings"]
    assert document["settings"]["ha_full_policy"] == "1"
    assert document["settings"]["traffic_ips_enabled"] == "1"
    assert document["settings"]["mail_alerts_enabled"] == "1"


def test_lists_graphs_and_protocol_names():
    assert feed_cap(False) == 20000
    assert feed_cap(True) == 100000
    assert parse_ip_network_list("# comment\n1.2.3.0/24 ; spamhaus\nnot-an-ip\n") == ["1.2.3.0/24"]
    assert "add fguard_block_ips 1.2.3.0/24" in ipset_restore_lines(["1.2.3.0/24"])
    text = rewrite_signatures(
        'drop ip any any -> any any (msg:"sample"; sid:5; rev:1;)\n'
        'drop ip any any -> any any (msg:"keep"; sid:6; rev:1;)',
        "alert",
        [5],
    )
    assert "# disabled sid 5" in text
    assert text.splitlines()[1].startswith("alert ")
    serious = rewrite_signatures(
        'alert tcp any any -> any any (msg:"trojan"; classtype:trojan-activity; sid:1; rev:1;)\n'
        'alert tcp any any -> any any (msg:"policy"; classtype:policy-violation; sid:2; rev:1;)',
        "serious",
        [],
    )
    assert serious.splitlines()[0].startswith("drop ")
    assert serious.splitlines()[1].startswith("alert ")
    proto = render_proto_rules()
    assert "alert tls" in proto and "drop " not in proto
    assert top_talkers([{"src_ip": "10.0.0.2"}, {"src_ip": "10.0.0.2"}, {"src_ip": "10.0.0.3"}])[0]["ip"] == "10.0.0.2"


def test_reboot_restores_only_what_was_enabled():
    quiet = boot_restore_plan({})
    assert quiet == {"ips": False, "tls": False, "ipset": False}
    armed = boot_restore_plan({
        "traffic_ips_enabled": "1",
        "tls_inspect_enabled": "1",
        "tls_inspect_confirmed": "1",
        "traffic_lists_extended": "1",
    })
    assert armed == {"ips": True, "tls": True, "ipset": True}
    assert boot_restore_plan({"tls_inspect_enabled": "1"})["tls"] is False


def test_synced_policy_round_trip(fresh_db):
    fresh_db.add_rule("Web", "BLOCK", "IN", local_port="80", schedule="mon 09:00-17:00", in_iface="eth1", out_iface="eth2")
    fresh_db.add_alias("office", "address", "10.1.0.0/24")
    fresh_db.add_vlan(10, "office", "eth1", ip_address="192.168.10.1", zone="LAN", enabled=1)
    fresh_db.add_bov_tunnel(
        "SiteA", "WireGuard", "203.0.113.10", "10.20.0.0/24",
        wg_private_key="priv", wg_public_key="pub", wg_peer_pubkey="peer",
        wg_preshared_key="psk", enabled=1,
    )
    fresh_db.save_ssl_vpn_config(enabled=1, status="Running", ca_cert="CA", server_cert="CRT", server_key="KEY")
    fresh_db.add_ssl_vpn_route("10.0.0.0", "255.255.255.0", "lan")
    fresh_db.add_vpn_user("alice", "hash-alice", full_name="Alice")
    fresh_db.set_setting("admin_password_hash", "keep-me")
    fresh_db.set_setting("ha_full_policy", "1")
    document = sanitize_policy(build_policy(
        fresh_db.get_rules(), fresh_db.get_nat_rules(), fresh_db.list_aliases(), fresh_db.get_all_settings(),
        vlans=fresh_db.get_vlans(),
        bov_tunnels=fresh_db.get_bov_tunnels(),
        ssl_vpn=fresh_db.get_ssl_vpn_config(),
        ssl_vpn_routes=fresh_db.get_ssl_vpn_routes(),
        vpn_users=fresh_db.get_vpn_users_for_ha(),
    ))
    assert document["vlans"][0]["vlan_id"] == 10
    assert document["bov_tunnels"][0]["wg_private_key"] == "priv"
    assert document["ssl_vpn"]["ca_cert"] == "CA"
    assert document["vpn_users"][0]["password_hash"] == "hash-alice"
    fresh_db.set_setting("admin_password_hash", "keep-me")
    fresh_db.replace_synced_policy(document)
    web = next(rule for rule in fresh_db.get_rules() if rule["name"] == "Web")
    assert web["schedule"] == "mon 09:00-17:00"
    assert web["in_iface"] == "eth1"
    assert fresh_db.alias_map()["office"]["values"] == ["10.1.0.0/24"]
    assert fresh_db.get_setting("admin_password_hash") == "keep-me"
    vlan = fresh_db.get_vlans()[0]
    assert vlan["name"] == "office" and vlan["ip_address"] == "192.168.10.1"
    tunnel = fresh_db.get_bov_tunnels()[0]
    assert tunnel["name"] == "SiteA" and tunnel["wg_peer_pubkey"] == "peer"
    assert fresh_db.get_ssl_vpn_config()["status"] == "Running"
    assert fresh_db.get_ssl_vpn_routes()[0]["network"] == "10.0.0.0"
    assert fresh_db.get_vpn_users_for_ha()[0]["password_hash"] == "hash-alice"


def test_failback_import_only_when_peer_stamp_newer(fresh_db, tmp_path):
    from core.parity import apply_synced_policy, export_policy, import_policy_for_failback

    fresh_db.set_setting("ha_full_policy", "1")
    fresh_db.save_ha_config(role="MASTER", enabled=1, sync_enabled=1)
    fresh_db.add_rule("LocalOnly", "ALLOW", "IN", local_port="22")
    export_policy(str(tmp_path))
    local_stamp = fresh_db.get_setting("ha_policy_exported_at")
    assert local_stamp

    peer_doc = {
        "rules": [{"id": 99, "name": "FromBackup", "action": "ALLOW", "direction": "IN",
                   "protocol": "TCP", "local_port": "443", "enabled": 1}],
        "nat_rules": [],
        "aliases": [],
        "settings": {"ha_full_policy": "1"},
        "ha_shared": {},
        "vlans": [],
        "bov_tunnels": [],
        "ssl_vpn": {},
        "ssl_vpn_routes": [],
        "vpn_users": [],
        "exported_at": "2099-01-01T00:00:00",
    }
    peer_path = tmp_path / "peer-ha-policy.json"
    peer_path.write_text(__import__("json").dumps(peer_doc), encoding="utf-8")

    assert import_policy_for_failback(str(peer_path)) is True
    names = {r["name"] for r in fresh_db.get_rules()}
    assert "FromBackup" in names
    assert fresh_db.get_setting("ha_policy_exported_at") == "2099-01-01T00:00:00"
    assert fresh_db.get_ha_config()["role"] == "MASTER"

    # Same or older stamp must not wipe / re-import.
    peer_doc["exported_at"] = "2099-01-01T00:00:00"
    peer_doc["rules"] = []
    peer_path.write_text(__import__("json").dumps(peer_doc), encoding="utf-8")
    assert import_policy_for_failback(str(peer_path)) is False
    assert "FromBackup" in {r["name"] for r in fresh_db.get_rules()}

    # Missing stamp → refuse (never absorb unstamped wipe risk).
    del peer_doc["exported_at"]
    peer_path.write_text(__import__("json").dumps(peer_doc), encoding="utf-8")
    assert import_policy_for_failback(str(peer_path)) is False


def test_ha_policy_includes_vlan_and_vpn_blocks():
    document = sanitize_policy(build_policy([], [], [], {"ha_full_policy": "1"}, vlans=[], bov_tunnels=[]))
    assert "vlans" in document and "bov_tunnels" in document
    assert "ssl_vpn" in document and "vpn_users" in document
    assert "ha_shared" in document


def test_ha_shared_sanitizes_only_known_keys():
    document = sanitize_policy(build_policy(
        [], [], [], {"ha_full_policy": "1"},
        ha_shared={
            "wan_virtual_ip": " 192.168.1.254 ",
            "wan_interface": "eth0",
            "role": "MASTER",
            "priority": 100,
            "bogus": "x",
        },
    ))
    assert document["ha_shared"]["wan_virtual_ip"] == "192.168.1.254"
    assert "role" not in document["ha_shared"]
    assert "priority" not in document["ha_shared"]
    assert "bogus" not in document["ha_shared"]
