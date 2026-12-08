import types

from core import dashboard_analytics


def test_bandwidth_series_sums_interfaces():
    samples = [
        {"timestamp": "2026-12-06T10:00:00", "iface": "eth0", "rx_bps": 1.5, "tx_bps": 0.5},
        {"timestamp": "2026-12-06T10:00:00", "iface": "eth1", "rx_bps": 0.5, "tx_bps": 0.25},
        {"timestamp": "2026-12-06T10:01:00", "iface": "eth0", "rx_bps": 2.0, "tx_bps": 1.0},
    ]
    series = dashboard_analytics.bandwidth_series(samples)
    assert series["labels"] == ["10:00", "10:01"]
    assert series["rx_mbps"] == [2.0, 2.0]
    assert series["tx_mbps"] == [0.75, 1.0]


def test_action_and_severity_breakdown():
    logs = [
        {"action": "ALLOW", "src_ip": "10.0.0.2", "dst_ip": "1.1.1.1", "rule_name": "Outgoing"},
        {"action": "BLOCK", "src_ip": "10.0.0.3", "dst_ip": "8.8.8.8", "rule_name": "Default Block All IN"},
        {"action": "THREAT", "src_ip": "10.0.0.4", "dst_ip": "8.8.8.8", "rule_name": "IPS",
         "details": "[HIGH] scan"},
    ]
    actions = dashboard_analytics.action_breakdown(logs)
    assert actions["labels"][0] in ("ALLOW", "BLOCK", "THREAT")
    assert sum(actions["counts"]) == 3
    severity = dashboard_analytics.threat_severity(
        [{"severity": "CRITICAL", "name": "flood"}],
        [logs[2]],
    )
    assert "CRITICAL" in severity["labels"]
    assert "HIGH" in severity["labels"]
    dest = dashboard_analytics.top_destinations(logs, limit=2)
    assert dest[0]["ip"] == "8.8.8.8"
    assert dest[0]["count"] == 2
    blocks = dashboard_analytics.summarize_blocks(logs[1:])
    assert blocks["by_rule"][0][0] in ("Default Block All IN", "IPS")


def test_build_report_shape_without_sampling(monkeypatch):
    monkeypatch.setattr(dashboard_analytics, "record_bandwidth_sample", lambda: False)
    monkeypatch.setattr(dashboard_analytics.database, "get_logs", lambda limit=800: [
        {"action": "ALLOW", "src_ip": "10.0.0.1", "dst_ip": "1.1.1.1", "rule_name": "Outgoing",
         "timestamp": "2026-12-06T12:00:00"},
    ])
    monkeypatch.setattr(dashboard_analytics.database, "recent_traffic_samples", lambda limit=240: [])
    monkeypatch.setattr(dashboard_analytics.database, "get_log_stats", lambda: {
        "blocked": 1, "today_blocked": 1, "today": 2, "total": 3,
    })

    fake_ips = types.SimpleNamespace(get_alerts=lambda n=100: [])
    fake_monitor = types.SimpleNamespace(
        get_connections=lambda: [],
        get_network_stats=lambda: {"bytes_sent": 1024, "bytes_recv": 2048},
        format_bytes=lambda n: "%s B" % n,
    )
    fake_reputation = types.SimpleNamespace(get_ddos_stats=lambda: {"blocked_count": 0})

    import core
    monkeypatch.setattr(core, "ips", fake_ips, raising=False)
    monkeypatch.setattr(core, "monitor", fake_monitor, raising=False)
    monkeypatch.setattr(core, "reputation", fake_reputation, raising=False)

    report = dashboard_analytics.build_report(sample=False)
    assert "bandwidth" in report
    assert "top_talkers" in report
    assert "severity" in report
    assert report["summary"]["connections"] == 0
    assert report["summary"]["blocked"] == 1
