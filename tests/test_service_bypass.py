from datetime import datetime

import pytest

from core.service_bypass import (
    APP_DNS_PORT, WEB_DNS_PORT, app_bypass_rules, bypass_sources, check_bypass_rule,
    dns_bypass_rules, exception_flags, normalize_source, split_sources,
)
from core.tls_dispatch import client_exempt


def _rule(**kwargs):
    rule = {
        "enabled": 1,
        "action": "ALLOW",
        "direction": "OUT",
        "local_ip": "192.168.1.40",
        "skip_web": 1,
        "skip_app": 1,
        "schedule": "",
    }
    rule.update(kwargs)
    return rule


def test_exception_names_one_device_or_one_network():
    assert normalize_source("192.168.1.40") == "192.168.1.40"
    assert normalize_source("10.1.0.0/24") == "10.1.0.0/24"
    assert normalize_source("") == ""
    assert normalize_source("ANY") == ""
    with pytest.raises(ValueError):
        normalize_source("10.0.0.0/8")
    with pytest.raises(ValueError):
        check_bypass_rule(_rule(local_ip=""))
    with pytest.raises(ValueError):
        check_bypass_rule(_rule(action="BLOCK"))
    with pytest.raises(ValueError):
        check_bypass_rule(_rule(direction="IN"))
    check_bypass_rule(_rule(skip_web=1, skip_app=0))
    check_bypass_rule({"action": "BLOCK", "skip_web": 0, "skip_app": 0})


def test_only_an_enabled_allow_for_that_device_is_exempt():
    monday = datetime(2026, 11, 30, 12, 0)
    rules = [
        _rule(),
        _rule(local_ip="192.168.1.41", enabled=0),
        _rule(local_ip="192.168.1.42", skip_web=0, skip_app=0),
        _rule(local_ip="10.1.0.0/24", direction="BOTH"),
        _rule(local_ip="10.2.0.5", schedule="sun 09:00-17:00"),
    ]
    assert bypass_sources(rules, groups_on=False, moment=monday) == [
        "192.168.1.40", "10.1.0.0/24", "10.2.0.5",
    ]
    assert bypass_sources(rules, groups_on=True, moment=monday) == [
        "192.168.1.40", "10.1.0.0/24",
    ]
    aliases = {"pc": {"kind": "address", "values": ["192.168.1.50"]}}
    grouped = bypass_sources(
        [_rule(local_ip="@pc")], aliases=aliases, groups_on=True, moment=monday,
    )
    assert grouped == ["192.168.1.50"]


def test_web_filter_and_application_control_are_separate():
    rules = [
        _rule(local_ip="192.168.1.40", skip_web=1, skip_app=0),
        _rule(local_ip="192.168.1.41", skip_web=0, skip_app=1),
    ]
    assert bypass_sources(rules, kind="web") == ["192.168.1.40"]
    assert bypass_sources(rules, kind="app") == ["192.168.1.41"]
    legacy = {
        "enabled": 1, "action": "ALLOW", "direction": "OUT",
        "local_ip": "10.9.9.9", "skip_filter": 1,
    }
    assert exception_flags(legacy) == (True, True)
    assert bypass_sources([legacy], kind="web") == ["10.9.9.9"]
    assert bypass_sources([legacy], kind="app") == ["10.9.9.9"]

    web_only, app_only, both = split_sources(["192.168.1.40"], ["192.168.1.41"])
    dns = dns_bypass_rules(web_only, app_only, both)
    web_redirects = [rule for rule in dns if rule[-1] == str(APP_DNS_PORT)]
    app_redirects = [rule for rule in dns if rule[-1] == str(WEB_DNS_PORT)]
    assert web_redirects[0][1] == "192.168.1.40"
    assert app_redirects[0][1] == "192.168.1.41"
    assert "192.168.1.40" not in str(app_bypass_rules(app_only))
    assert app_bypass_rules(["192.168.1.41"])[0][1] == "192.168.1.41"


def test_dns_and_app_rules_skip_the_named_source():
    dns = dns_bypass_rules([], [], ["192.168.1.40"])
    local = [rule for rule in dns if "DNAT" in rule]
    assert local[0][:6] == ["-s", "192.168.1.40", "-p", "udp", "--dport", "53"]
    assert "--to-destination" in local[0]
    assert [rule for rule in dns if rule[-1] == "RETURN"]
    app = app_bypass_rules(["192.168.1.40"])
    assert app == [[
        "-s", "192.168.1.40", "-m", "comment", "--comment", "fguard_svc_bypass", "-j", "RETURN",
    ]]


def test_https_category_block_skips_the_same_device():
    assert client_exempt("192.168.1.40", ["192.168.1.40"])
    assert client_exempt("10.1.0.8", ["10.1.0.0/24"])
    assert not client_exempt("192.168.1.41", ["192.168.1.40"])
    assert not client_exempt("", ["192.168.1.40"])


def test_exception_survives_policy_sync(fresh_db):
    fresh_db.add_rule(
        "Boss PC", "ALLOW", "OUT", local_ip="192.168.1.40", skip_web=1, skip_app=0,
    )
    document = {
        "rules": fresh_db.get_rules(),
        "nat_rules": [],
        "aliases": [],
        "settings": {},
    }
    fresh_db.replace_synced_policy(document)
    saved = next(rule for rule in fresh_db.get_rules() if rule["name"] == "Boss PC")
    assert saved["skip_web"] == 1
    assert saved["skip_app"] == 0
    assert saved["local_ip"] == "192.168.1.40"
