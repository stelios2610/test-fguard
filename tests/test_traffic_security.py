import json

import pytest

from core.fleet import health_url, normalize_base_url, token_matches
from core.session_sync import render_conntrackd_conf
from core.traffic_security import (
    certificate_dns_lines,
    dnsmasq_lines,
    guest_dns_rules,
    own_redirect_rules,
    parse_iface_ipv4,
    interface_rates,
    nfqueue_rules,
    parse_domain_list,
    parse_eve_line,
    render_app_rules,
    package_install_argv,
    render_suricata_yaml,
    summarize_blocks,
    parse_tls_exclusions,
    tls_exclude_rules,
    tls_plan,
    tls_private_rules,
    tls_ipv6_rules,
    tls_raw_rules,
    inspection_ifaces,
    feed_kept,
    domain_left_open,
    guest_bypass_rules,
    guest_networks,
    ips_passthrough_rules,
    ips_jump_rules,
    parse_ips_exempt_ports,
    format_port_chunks,
    office_port_rules,
    category_domain_safe,
    INSPECTION_CA_CONFIG,
)


def test_suricata_yaml_fails_open():
    text = render_suricata_yaml(["10.1.0.0/24"], ["lan0", "wan0"], file_store=True)
    assert "fail-open: yes" in text
    assert "10.1.0.0/24" in text
    assert "write-fileinfo: yes" in text


def test_forward_rules_use_queue_bypass():
    rules = nfqueue_rules(["lan0", "wan0"], "wan0")
    assert len(rules) == 1
    assert rules[0][:2] == ["-i", "lan0"]
    assert "--queue-bypass" in rules[0]
    assert "fguard_traffic_ips" in rules[0]


def test_eve_alert_and_file_events():
    alert = parse_eve_line(json.dumps({
        "event_type": "alert",
        "src_ip": "10.1.0.5",
        "dest_ip": "1.2.3.4",
        "src_port": 40000,
        "dest_port": 443,
        "alert": {"signature": "Test drop", "severity": 1, "action": "blocked"},
    }))
    assert alert["kind"] == "alert"
    assert alert["signature"] == "Test drop"
    assert parse_eve_line("{") is None
    stored = parse_eve_line(json.dumps({
        "event_type": "fileinfo",
        "src_ip": "10.1.0.5",
        "stored": True,
        "fileinfo": {"filename": "setup.exe", "sha256": "abc"},
    }))
    assert stored["sha256"] == "abc"


def test_category_list_and_dns_lines():
    domains = parse_domain_list(
        "# comment\n0.0.0.0 bad.example\nwww.phish.example\nnot a domain\n"
    )
    assert domains == ["bad.example", "phish.example"]
    text = dnsmasq_lines(["bad.example"])
    assert "address=/bad.example/0.0.0.0" in text
    assert "address=/bad.example/::" in text


def test_app_rules_skip_short_names():
    text = render_app_rules([{"name": "YouTube", "domains": ["yt", "youtube.com"]}])
    assert "youtube.com" in text
    assert 'content:"yt"' not in text
    assert "sid:9100001" in text


def test_block_summary_counts_reasons():
    rows = [
        {"rule_name": "Test drop", "src_ip": "10.1.0.5"},
        {"rule_name": "Test drop", "src_ip": "10.1.0.6"},
    ]
    report = summarize_blocks(rows)
    assert report["total"] == 2
    assert report["by_rule"][0] == ("Test drop", 2)


def test_measured_rates_use_byte_counters():
    before = {"wan0": {"rx_bytes": 0, "tx_bytes": 100}}
    after = {"wan0": {"rx_bytes": 1_000_000, "tx_bytes": 100}}
    rates = interface_rates(before, after, 1)
    assert rates["wan0"]["rx_mbps"] == 8.0
    assert rates["wan0"]["tx_mbps"] == 0.0


def test_tls_exclusions_are_ipv4_sources():
    assert parse_tls_exclusions("192.168.0.40\n# camera\n192.168.0.40\n10.0.0.0/24") == [
        "192.168.0.40", "10.0.0.0/24",
    ]
    with pytest.raises(ValueError):
        parse_tls_exclusions("camera.local")
    nat_rules, filter_rules = tls_exclude_rules("lan0", ["192.168.0.40"])
    assert nat_rules[0][nat_rules[0].index("-s") + 1] == "192.168.0.40"
    assert nat_rules[0][-1] == "RETURN"
    assert "udp" in filter_rules[0] and "--dport" in filter_rules[0]
    assert filter_rules[0][-1] == "ACCEPT"
    assert tls_exclude_rules("", ["192.168.0.40"]) == ([], [])


def test_private_networks_and_rdp_stay_off_the_queue():
    nat_rules, filter_rules = tls_private_rules("lan0")
    assert any(rule[rule.index("-d") + 1] == "192.168.0.0/16" and rule[-1] == "RETURN" for rule in nat_rules)
    assert any(rule[-1] == "ACCEPT" and "udp" in rule for rule in filter_rules)
    assert tls_private_rules("") == ([], [])
    ipv6 = tls_ipv6_rules("lan0")
    assert ipv6[0][-1] == "RETURN" and "fc00::/7" in ipv6[0]
    tunnel = next(rule for rule in ipv6 if "-o" in rule)
    assert tunnel[tunnel.index("-o") + 1] == "tun+"
    assert ipv6[-2][-1] == "DROP" and "udp" in ipv6[-2]
    assert "REJECT" in ipv6[-1] and "tcp-reset" in ipv6[-1]
    assert tls_ipv6_rules("") == []
    from core.traffic_security import tls_global_raw_rules, tls_nft_script, tls_source_redirect_rules
    redirect = tls_source_redirect_rules()
    assert "-i" not in redirect[0]
    assert redirect[0][redirect[0].index("-s") + 1] == "10.0.0.0/8"
    assert redirect[0][-1] == "8443"
    global_v4, global_v6 = tls_global_raw_rules()
    assert "-i" not in global_v6[-1]
    assert global_v6[-1][-1] == "DROP" and "tcp" in global_v6[-1]
    assert global_v4[-1][-1] == "DROP" and global_v4[-1][global_v4[-1].index("-s") + 1] == "192.168.0.0/16"
    nft = tls_nft_script(["192.168.20.0/24"], ["192.168.0.40"])
    assert "ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } tcp dport 443 redirect to :8443" in nft
    assert "meta nfproto ipv6 tcp dport 443 drop" in nft
    assert "ip saddr 192.168.20.0/24 tcp dport 443 return" in nft
    assert "iifname" not in nft
    raw_v4, raw_v6 = tls_raw_rules("lan0")
    assert raw_v4[0][-1] == "RETURN" and "10.0.0.0/8" in raw_v4[0]
    assert raw_v4[-1][-1] == "DROP" and "udp" in raw_v4[-1]
    assert raw_v6[-1][-1] == "DROP" and "tcp" in raw_v6[-1]
    assert tls_raw_rules("") == ([], [])
    office = [{"enabled": 1, "name": "office", "parent_interface": "lan0", "vlan_id": 10, "ip_address": "192.168.10.1"}]
    guest = [{"enabled": 1, "name": "guest", "parent_interface": "lan0", "vlan_id": 20, "description": "visitors", "ip_address": "192.168.20.1", "netmask": "255.255.255.0"}]
    assert inspection_ifaces("lan0", office) == ["lan0"]
    assert inspection_ifaces("lan0", guest) == ["lan0"]
    lan_vlan = [dict(office[0], zone="LAN")]
    assert inspection_ifaces("lan0", lan_vlan) == ["lan0", "lan0.10"]
    guest_rules = guest_bypass_rules("lan0", ["192.168.20.0/24"])
    assert "-i" not in guest_rules[0]
    assert guest_rules[0][guest_rules[0].index("-s") + 1] == "192.168.20.0/24"
    assert guest_networks(guest) == ["192.168.20.0/24"]
    assert guest_networks(office) == []
    cert_dns = certificate_dns_lines(["pornhub.com"], "192.168.1.1")
    assert "address=/pornhub.com/192.168.1.1" in cert_dns
    assert "0.0.0.0" not in cert_dns
    assert certificate_dns_lines(["pornhub.com"], "") == "# Blocked names are answered with the firewall address.\n"
    assert parse_iface_ipv4("2: lan0 inet 192.168.1.1/24 brd 192.168.1.255 scope global lan0") == "192.168.1.1"
    redirect = own_redirect_rules("lan0", ["192.168.1.1"])
    assert redirect[0][redirect[0].index("-d") + 1] == "192.168.1.1"
    assert redirect[0][-1] == "8443"
    assert guest_dns_rules(["192.168.20.0/24"])[0][-1] == "1.1.1.1:53"
    assert feed_kept("Gambling", {"Gambling": 0}) is False
    assert feed_kept("Social", {"Social Media": 1}) is True
    assert feed_kept("Proxy", {"Anonymizers": 0}) is False
    assert feed_kept("Peer", {"Peer-to-peer": 0}) is False
    assert feed_kept("Malware", {"Malware": 1}) is True
    assert domain_left_open("www.youtube.com", ["youtube.com"])
    assert domain_left_open("wikipedia.org", ["youtube.com"]) is False
    from core.web_filter import without_allows
    assert without_allows(["bwin.com", "youtube.com"], ["youtube.com"]) == ["bwin.com"]
    assert without_allows(["example.com"], ["news.example.com"]) == []
    passed = ips_passthrough_rules()
    assert ["-d", "10.0.0.0/8", "-j", "RETURN"] in passed
    joined = " ".join(" ".join(rule) for rule in passed)
    assert "3389" in joined and "993" in joined and "9100" in joined and "631" in joined
    assert ["-o", "wg+", "-j", "RETURN"] in passed
    jump = ips_jump_rules(["lan0"], "wan0")
    assert jump[0][-1] == "FGUARD_IPS"
    assert "NFQUEUE" not in jump[0]


def test_ips_exempt_ports_merge_and_chunk(monkeypatch):
    assert parse_ips_exempt_ports("8444, 8080\n8444") == [8444, 8080]
    with pytest.raises(ValueError):
        parse_ips_exempt_ports("admin")
    assert format_port_chunks(list(range(1, 17))) == [
        "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
        "16",
    ]
    monkeypatch.setattr(
        "core.traffic_security.custom_ips_exempt_ports",
        lambda: [8444, 8080],
    )
    joined = " ".join(" ".join(rule) for rule in office_port_rules())
    assert "8444" in joined and "8080" in joined and "993" in joined
    assert joined.count("--dports") >= 2


def test_fortigate_policy_inspects_only_public_names():
    import struct
    from core.tls_dispatch import (
        block_response, certificate_name, client_hello_ready, dest_is_private, name_blocked, name_exempt, parse_sni, should_inspect,
    )

    assert dest_is_private("192.168.0.40")
    assert dest_is_private("10.8.0.1")
    assert dest_is_private("100.64.0.1")
    assert dest_is_private("1.1.1.1") is False
    assert name_exempt("login.microsoftonline.com")
    assert name_exempt("update.microsoft.com")
    assert name_exempt("notmicrosoft.com") is False
    assert name_exempt("")
    assert should_inspect("192.168.1.20", "bwin.com", blocked={"bwin.com"}, local=set()) is False
    assert should_inspect("192.168.1.20", "printer.local", blocked={"bwin.com"}, local=set()) is False
    assert should_inspect("192.168.1.1", "", blocked=set(), local={"192.168.1.1"})
    assert should_inspect("1.1.1.1", "login.microsoftonline.com") is False
    assert should_inspect("1.1.1.1", "www.google.com") is False
    assert should_inspect("1.1.1.1", "news.example")
    assert should_inspect("1.1.1.1", "www.youtube.com")
    assert should_inspect("1.1.1.1", "www.bwin.com", blocked={"bwin.com"})
    assert name_blocked("www.bwin.com", {"bwin.com"})
    assert should_inspect("1.1.1.1", "")
    from core.web_filter import hosts_block_lines
    assert hosts_block_lines([]) == []
    assert "0.0.0.0 blocked.example" in hosts_block_lines(["blocked.example"])
    assert certificate_name("www.wikipedia.org") == "www.wikipedia.org"
    assert certificate_name("") == "inspect.invalid"

    host = b"news.example"
    extension = struct.pack("!HH", 0, len(host) + 5) + struct.pack("!H", len(host) + 3)
    extension += b"\x00" + struct.pack("!H", len(host)) + host
    hello = b"\x03\x03" + (b"\x11" * 32) + b"\x00" + b"\x00\x02\x00\x2f" + b"\x01\x00"
    hello += struct.pack("!H", len(extension)) + extension
    record_body = b"\x01" + struct.pack("!I", len(hello))[1:] + hello
    record = b"\x16\x03\x01" + struct.pack("!H", len(record_body)) + record_body
    assert parse_sni(record) == "news.example"
    assert parse_sni(b"not-tls") == ""
    assert client_hello_ready(record)
    assert client_hello_ready(record[:12]) is False
    assert should_inspect("185.15.58.224", "www.wikipedia.org")
    assert should_inspect("185.15.58.224", "www.wikipedia.org", blocked={"wikipedia.org"})
    page = block_response("www.youtube.com")
    assert b"403 Forbidden" in page and "firewall".encode("utf-8") in page
    assert name_exempt("www.wikipedia.org") is False

    padding = struct.pack("!HH", 21, 1400) + (b"\x00" * 1400)
    late = padding + extension
    late_hello = b"\x03\x03" + (b"\x11" * 32) + b"\x00" + b"\x00\x02\x00\x2f" + b"\x01\x00"
    late_hello += struct.pack("!H", len(late)) + late
    late_body = b"\x01" + struct.pack("!I", len(late_hello))[1:] + late_hello
    late_record = b"\x16\x03\x01" + struct.pack("!H", len(late_body)) + late_body
    assert client_hello_ready(late_record[:1200]) is False
    assert parse_sni(late_record[:1200]) == ""
    assert client_hello_ready(late_record)
    assert parse_sni(late_record) == "news.example"


def test_downloaded_file_is_scanned_before_it_is_saved():
    from core.tls_dispatch import _relay_scanned

    class Pipe:
        def __init__(self, data=b""):
            self.inbox = data
            self.sent = b""

        def recv(self, size):
            part = self.inbox[:size]
            self.inbox = self.inbox[size:]
            return part

        def sendall(self, data):
            self.sent += data

    page = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello"
    upstream = Pipe(page)
    client = Pipe()
    seen = []
    _relay_scanned(client, upstream, lambda body: seen.append(body) or "")
    assert client.sent.endswith(b"hello")
    assert seen == []
    payload = b"MZ-fake"
    upstream = Pipe(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
        b"Content-Length: 7\r\n\r\n" + payload
    )
    client = Pipe()
    _relay_scanned(client, upstream, lambda body: "Eicar-Test" if body == payload else "")
    assert b"antivirus" in client.sent
    assert payload not in client.sent
    upstream = Pipe(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\n"
        b"Content-Length: 7\r\n\r\n" + payload
    )
    client = Pipe()
    _relay_scanned(client, upstream, lambda body: "")
    assert client.sent.endswith(payload)


def test_category_feed_keeps_normal_names():
    assert category_domain_safe("bad.example")
    assert category_domain_safe("google.com") is False
    assert category_domain_safe("com") is False
    assert "CA:TRUE" in INSPECTION_CA_CONFIG
    assert "keyCertSign" in INSPECTION_CA_CONFIG


def test_tls_stays_off_without_confirmation():
    assert tls_plan(False, False)["enabled"] is False
    with pytest.raises(ValueError):
        tls_plan(True, False)


def test_conntrackd_uses_the_peer():
    text = render_conntrackd_conf("10.0.0.1", "10.0.0.2", "eth1")
    assert "IPv4_address 10.0.0.1" in text
    assert "IPv4_Destination_Address 10.0.0.2" in text
    assert "Port 3780" in text
    with pytest.raises(ValueError):
        render_conntrackd_conf("", "10.0.0.2", "eth1")


def test_commercial_inspection_stays_selective():
    import io
    import tarfile
    from core.commercial import (
        extract_rules_from_tar, filter_policy, quic_rules,
        render_appid_rules, render_https_category_rules, rule_file_list,
    )
    from core.traffic_security import TLS_BYPASS, sslsplit_command
    assert "fguard-signatures.rules" in rule_file_list(signatures=True)
    assert "fguard-signatures.rules" not in rule_file_list()
    text = render_appid_rules((("Zoom", ("zoom.us",)),))
    assert "alert tls" in text and "drop tls" not in text
    assert 'content:"zoom.us"' in text
    categories = render_https_category_rules(["bad.example"])
    assert 'msg:"FGUARD category bad.example"' in categories
    assert quic_rules(["lan0"])[0][3:5] == ["udp", "--dport"]
    assert "nbg.gr" in TLS_BYPASS and "windowsupdate.com" in TLS_BYPASS
    command = sslsplit_command({
        "ca_key": "/tmp/ca.key", "ca_cert": "/tmp/ca.crt", "listen_port": 8443,
        "content_log": "/tmp/tls",
    })
    assert "-S" in command and "/tmp/tls" in command
    blob = io.BytesIO()
    with tarfile.open(fileobj=blob, mode="w:gz") as archive:
        payload = b'alert ip any any -> any any (msg:"sample"; sid:1; rev:1;)\n'
        info = tarfile.TarInfo("rules/emerging-test.rules")
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
        bad = tarfile.TarInfo("../evil.rules")
        bad.size = 4
        archive.addfile(bad, io.BytesIO(b"nope"))
    rules = extract_rules_from_tar(blob.getvalue())
    assert "sid:1" in rules and "nope" not in rules
    policy = filter_policy({"traffic_ips_enabled": "1", "tls_inspect_enabled": "1", "apps": {"YouTube": "1", "nope": "1"}}, ["YouTube"])
    assert policy["traffic_ips_enabled"] == "1"
    assert policy["tls_refused"] == "1"
    assert policy["apps"] == {"YouTube": "1"}


def test_download_buttons_install_with_apt():
    assert package_install_argv("suricata") == ["apt-get", "install", "-y", "suricata"]
    assert package_install_argv(["clamav", "clamav-freshclam"])[:4] == ["apt-get", "install", "-y", "clamav"]
    with pytest.raises(ValueError):
        package_install_argv("suricata;rm")


def test_fleet_url_rejects_metadata_and_passwords():
    assert normalize_base_url("https://firewall.example:8080/ui") == "https://firewall.example:8080"
    with pytest.raises(ValueError):
        normalize_base_url("http://169.254.169.254/latest")
    with pytest.raises(ValueError):
        normalize_base_url("https://admin:secret@firewall.example")
    assert health_url("https://firewall.example").endswith("/api/fleet/health")
    assert token_matches("same-token", "same-token")
    assert token_matches("", "same-token") is False
