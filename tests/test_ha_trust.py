import base64
import ipaddress

from core.ha_manager import (
    known_hosts_line, parse_host_key, rsync_rsh, ssh_reload_command, write_known_hosts,
)


HOST_KEY = "ssh-ed25519 " + base64.b64encode(b"\x00" * 32).decode("ascii")


def test_parse_keyscan_line():
    keytype, blob = parse_host_key("10.0.0.2 " + HOST_KEY)
    assert keytype == "ssh-ed25519"
    assert blob.startswith("AAAA")


def test_known_hosts_line_uses_the_peer_ip():
    line = known_hosts_line("10.0.0.2", HOST_KEY)
    assert line.startswith("10.0.0.2 ssh-ed25519 ")
    ipaddress.ip_address(line.split()[0])


def test_hostname_peer_is_rejected():
    try:
        known_hosts_line("backup.example", HOST_KEY)
    except ValueError as exc:
        assert "IP address" in str(exc)
    else:
        raise AssertionError("hostname peer was accepted")


def test_ssh_commands_check_the_pinned_key():
    command = rsync_rsh("/etc/fguard/ha_known_hosts")
    assert "StrictHostKeyChecking=yes" in command
    assert "StrictHostKeyChecking=no" not in command
    assert "UserKnownHostsFile=/etc/fguard/ha_known_hosts" in command
    reload_cmd = ssh_reload_command("10.0.0.2")
    assert "StrictHostKeyChecking=no" not in " ".join(reload_cmd)
    assert "root@10.0.0.2" in reload_cmd


def test_known_hosts_file_is_that_one_key(tmp_path):
    path = tmp_path / "known_hosts"
    write_known_hosts("192.168.1.20", HOST_KEY, str(path))
    text = path.read_text()
    assert text.strip().endswith(HOST_KEY.split()[1])
    assert "192.168.1.20" in text


def test_source_does_not_disable_host_key_checking():
    with open("core/ha_manager.py", "r", encoding="utf-8") as handle:
        source = handle.read()
    assert "StrictHostKeyChecking=no" not in source


def test_ha_health_check_accepts_legacy_aegisguard_unit():
    with open("core/ha_manager.py", "r", encoding="utf-8") as handle:
        source = handle.read()
    assert "fguard-ha-check.sh" in source
    assert "systemctl is-active --quiet fguard" in source
    assert "systemctl is-active --quiet aegisguard" in source
    assert 'script "/usr/bin/systemctl is-active fguard"' not in source


def test_policy_clone_uses_peer_fallback_and_policy_import_reload():
    with open("core/ha_manager.py", "r", encoding="utf-8") as handle:
        source = handle.read()
    assert 'cfg.get("sync_peer") or cfg.get("peer_ip")' in source
    assert "import_policy_on_backup" in source
    assert 'database.set_setting("ha_full_policy", "1")' in source
    assert "Synced full policy clone" in source
    assert "WatchGuard" not in source


def test_peer_host_key_can_be_discovered_from_keyscan_output():
    from core.ha_manager import parse_host_key
    line = "10.16.0.2 ssh-ed25519 " + HOST_KEY.split()[1]
    keytype, blob = parse_host_key(line)
    assert keytype == "ssh-ed25519"
    assert blob == HOST_KEY.split()[1]


def test_ensure_peer_host_key_keeps_a_pasted_key(monkeypatch):
    from core import ha_manager

    def boom(_peer):
        raise AssertionError("keyscan should not run when a key was pasted")

    monkeypatch.setattr(ha_manager, "fetch_peer_host_key", boom)
    got = ha_manager.ensure_peer_host_key("10.16.0.2", HOST_KEY)
    assert got.startswith("ssh-ed25519 ")


def test_auth_pass_matches_rejects_default_and_mismatch():
    from core.ha_manager import DEFAULT_VRRP_PASSWORD, auth_pass_matches

    assert auth_pass_matches("secret1", "secret1")
    assert not auth_pass_matches("secret1", "secret2")
    assert not auth_pass_matches(DEFAULT_VRRP_PASSWORD, DEFAULT_VRRP_PASSWORD)
    assert not auth_pass_matches("", "secret1")


def test_parse_ssh_pubkey_keeps_ed25519_blob():
    from core.ha_manager import parse_ssh_pubkey

    line = parse_ssh_pubkey(HOST_KEY)
    assert line.startswith("ssh-ed25519 ")
    assert HOST_KEY.split()[1] in line


def test_accept_peer_trust_requires_matching_auth(monkeypatch, tmp_path):
    from core import ha_manager

    monkeypatch.setattr(ha_manager, "IS_LINUX", True)
    monkeypatch.setattr(ha_manager, "SSH_DIR", str(tmp_path / "ssh"))
    monkeypatch.setattr(ha_manager, "AUTHORIZED_KEYS", str(tmp_path / "ssh" / "authorized_keys"))
    monkeypatch.setattr(
        ha_manager.database,
        "get_ha_config",
        lambda: {"auth_pass": "cluster-secret"},
    )
    msg = ha_manager.accept_peer_trust("cluster-secret", HOST_KEY)
    assert "SSH trust" in msg
    text = (tmp_path / "ssh" / "authorized_keys").read_text()
    assert HOST_KEY.split()[1] in text
    try:
        ha_manager.accept_peer_trust("wrong", HOST_KEY)
    except ValueError as exc:
        assert "Auth Password" in str(exc) or "auth" in str(exc).lower()
    else:
        raise AssertionError("bad auth password was accepted")


def test_ui_and_api_have_no_watchguard_branding():
    for path in ("web/templates/ha.html", "web/api.py", "version.json"):
        with open(path, "r", encoding="utf-8") as handle:
            assert "WatchGuard" not in handle.read(), path


def test_ha_enables_root_key_login_for_sync():
    with open("core/ha_manager.py", "r", encoding="utf-8") as handle:
        source = handle.read()
    assert "ensure_root_key_login" in source
    assert "PermitRootLogin prohibit-password" in source
    assert "00-fguard-ha.conf" in source
    with open("install.sh", "r", encoding="utf-8") as handle:
        install = handle.read()
    assert "PermitRootLogin prohibit-password" in install
    assert "00-fguard-ha.conf" in install
    assert "PermitRootLogin no" not in install
    with open("build/post-update.sh", "r", encoding="utf-8") as handle:
        post = handle.read()
    assert "00-fguard-ha.conf" in post
    assert "PermitRootLogin prohibit-password" in post
    assert "sshd_config.d/*.conf" in post


def test_rewrite_permit_root_login_overrides_no(tmp_path):
    from core.ha_manager import _rewrite_permit_root_login

    path = tmp_path / "50-cloud-init.conf"
    path.write_text("PermitRootLogin no\nPasswordAuthentication yes\n")
    assert _rewrite_permit_root_login(str(path)) is True
    text = path.read_text()
    assert "PermitRootLogin prohibit-password" in text
    assert "PermitRootLogin no" not in text



def test_ssh_trust_and_sync_are_master_only():
    with open("core/ha_manager.py", "r", encoding="utf-8") as handle:
        source = handle.read()
    assert 'Only the MASTER node sets up SSH trust to the backup' in source
    assert 'Only the MASTER node pushes policy to the peer' in source
    assert "wait_peer_ssh_ready" in source
    assert "peer_ssh_probe" in source
    with open("web/api.py", "r", encoding="utf-8") as handle:
        api = handle.read()
    assert 'data["sync_enabled"] = 0' in api
    assert 'data["peer_hostkey"] = ""' in api
    assert "SSH trust is set only from the MASTER" in api
    assert "Always persist first" in api or "persist first" in api
    assert "ensure_local_ssh_identity" in api
    assert "trust_warning" in api


def test_wan_vip_writes_second_vrrp_instance(tmp_path, monkeypatch):
    from core import ha_manager

    conf = tmp_path / "keepalived.conf"
    monkeypatch.setattr(ha_manager, "KEEPALIVED_CONF", str(conf))
    monkeypatch.setattr(ha_manager, "CHECK_SCRIPT", str(tmp_path / "check.sh"))
    monkeypatch.setattr(ha_manager, "NOTIFY_SCRIPT", str(tmp_path / "notify.sh"))
    monkeypatch.setattr(ha_manager, "IS_LINUX", True)
    monkeypatch.setattr(ha_manager.database, "get_setting", lambda *a, **k: "")
    monkeypatch.setattr(
        ha_manager.database,
        "get_ha_config",
        lambda: {
            "enabled": 1,
            "role": "MASTER",
            "interface": "eth1",
            "virtual_ip": "10.16.0.254",
            "virtual_ip_mask": 24,
            "wan_interface": "eth0",
            "wan_virtual_ip": "192.168.1.254",
            "wan_virtual_ip_mask": 24,
            "router_id": 51,
            "priority": 100,
            "advert_interval": 1,
            "auth_pass": "secret12",
            "preempt": 1,
        },
    )
    ok, _ = ha_manager.write_keepalived_config()
    assert ok is True
    text = conf.read_text()
    assert "AEGIS_HA_WAN" in text
    assert "192.168.1.254/24" in text
    assert "interface eth0" in text
    assert "virtual_router_id 52" in text
    assert text.count('notify "') == 1


def test_ssl_vpn_config_gets_multihome_with_wan_vip(fresh_db, tmp_path, monkeypatch):
    from core import ssl_vpn

    monkeypatch.setattr(ssl_vpn, "SERVER_CONF", str(tmp_path / "server.conf"))
    monkeypatch.setattr(ssl_vpn, "SYSTEMD_CONF", str(tmp_path / "systemd.conf"))
    monkeypatch.setattr(ssl_vpn, "IS_LINUX", False)
    fresh_db.save_ssl_vpn_config(
        enabled=1, port=1194, protocol="udp", status="Running",
        ca_cert="CA", server_cert="CRT", server_key="KEY", dh_params="DH", ta_key="TA",
    )
    fresh_db.save_ha_config(wan_virtual_ip="192.168.1.254", wan_interface="eth0")
    ok, _ = ssl_vpn.write_server_config()
    assert ok is True
    text = (tmp_path / "server.conf").read_text()
    assert "multihome" in text
    assert "port 1194" in text


def test_backup_wan_vip_persists_in_ha_config(fresh_db):
    fresh_db.save_ha_config(
        role="BACKUP",
        priority=90,
        wan_interface="eth0",
        wan_virtual_ip="192.168.1.254",
        wan_virtual_ip_mask=24,
        virtual_ip="10.16.0.254",
        auth_pass="secret12",
        enabled=1,
    )
    cfg = fresh_db.get_ha_config()
    assert cfg["role"] == "BACKUP"
    assert cfg["wan_virtual_ip"] == "192.168.1.254"
    assert cfg["wan_interface"] == "eth0"
    assert cfg["wan_virtual_ip_mask"] == 24


def test_ha_shared_policy_applies_wan_vip_without_changing_role(fresh_db):
    from core.parity import build_policy, sanitize_policy

    fresh_db.save_ha_config(role="BACKUP", priority=90, virtual_ip="10.0.0.1", auth_pass="old")
    document = sanitize_policy(build_policy(
        [], [], [], {"ha_full_policy": "1"},
        ha_shared={
            "interface": "eth1",
            "virtual_ip": "10.16.0.254",
            "virtual_ip_mask": 24,
            "wan_interface": "eth0",
            "wan_virtual_ip": "192.168.1.254",
            "wan_virtual_ip_mask": 24,
            "router_id": 51,
            "advert_interval": 1,
            "auth_pass": "secret12",
            "preempt": 1,
        },
    ))
    assert document["ha_shared"]["wan_virtual_ip"] == "192.168.1.254"
    fresh_db.replace_synced_policy(document)
    cfg = fresh_db.get_ha_config()
    assert cfg["role"] == "BACKUP"
    assert cfg["priority"] == 90
    assert cfg["wan_virtual_ip"] == "192.168.1.254"
    assert cfg["wan_interface"] == "eth0"
    assert cfg["virtual_ip"] == "10.16.0.254"
    assert cfg["auth_pass"] == "secret12"


def test_wan_vip_requires_wan_interface(tmp_path, monkeypatch):
    from core import ha_manager

    monkeypatch.setattr(ha_manager, "KEEPALIVED_CONF", str(tmp_path / "keepalived.conf"))
    monkeypatch.setattr(ha_manager, "CHECK_SCRIPT", str(tmp_path / "check.sh"))
    monkeypatch.setattr(ha_manager, "NOTIFY_SCRIPT", str(tmp_path / "notify.sh"))
    monkeypatch.setattr(ha_manager.database, "get_setting", lambda *a, **k: "")
    monkeypatch.setattr(
        ha_manager.database,
        "get_ha_config",
        lambda: {
            "enabled": 1,
            "role": "MASTER",
            "interface": "eth1",
            "virtual_ip": "10.16.0.254",
            "wan_virtual_ip": "192.168.1.254",
            "wan_interface": "",
            "auth_pass": "secret12",
            "router_id": 51,
            "priority": 100,
            "preempt": 1,
        },
    )
    ok, msg = ha_manager.write_keepalived_config()
    assert ok is False
    assert "WAN interface" in msg


def test_failover_activates_vlan_and_vpn_on_master_only():
    with open("core/ha_manager.py", "r", encoding="utf-8") as handle:
        source = handle.read()
    assert "activate_failover_services" in source
    assert "demote_failover_services" in source
    assert "ensure_notify_script" in source
    assert "apply_vlans(persist=False)" in source
    assert "restore_tunnels_on_boot" in source
    assert "connect_tunnel" in source
    assert "start_server" in source
    assert "ensure_nat_rules" in source
    assert "release_vlan_addresses" in source
    assert "run_ha_hook" in source
    assert "network_manager.ensure_nat_rules" in source
    assert "refresh_for_wan_vip" in source
    with open("core/ssl_vpn.py", "r", encoding="utf-8") as handle:
        ssl = handle.read()
    assert "multihome" in ssl
    assert "ensure_wan_input_allow" in ssl
    assert "refresh_for_wan_vip" in ssl
    with open("web/api.py", "r", encoding="utf-8") as handle:
        api = handle.read()
    assert "is_active_node" in api
    assert "ensure_notify_script" in api
    assert "activate_failover_services" in api
    assert "demote_failover_services" in api
    with open("build/post-update.sh", "r", encoding="utf-8") as handle:
        post = handle.read()
    assert "ensure_notify_script" in post
