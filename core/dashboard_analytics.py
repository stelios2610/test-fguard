"""Dashboard analytics for a WatchGuard-style overview.

Uses traffic samples, firewall logs, and live IPS alerts. No external chart CDN.
"""
from collections import Counter, defaultdict
from datetime import datetime, timedelta

from db import database
from core.parity import top_talkers


def _parse_ts(value):
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", ""))
    except ValueError:
        return None


def _hour_label(moment):
    return moment.strftime("%H:%M")


def record_bandwidth_sample():
    """Store one live Mbps sample so the bandwidth chart fills while the dashboard is open."""
    try:
        from core.traffic_security import record_samples
        record_samples()
        return True
    except Exception:
        return False


def bandwidth_series(samples, points=36):
    """Sum all interfaces into one inbound/outbound series."""
    by_ts = defaultdict(lambda: {"rx": 0.0, "tx": 0.0})
    for row in samples or []:
        key = (row.get("timestamp") or "")[:19]
        if not key:
            continue
        by_ts[key]["rx"] += float(row.get("rx_bps") or 0)
        by_ts[key]["tx"] += float(row.get("tx_bps") or 0)
    ordered = sorted(by_ts.items())[-points:]
    return {
        "labels": [item[0][11:16] if len(item[0]) >= 16 else item[0] for item in ordered],
        "rx_mbps": [round(item[1]["rx"], 3) for item in ordered],
        "tx_mbps": [round(item[1]["tx"], 3) for item in ordered],
    }


def events_by_hour(logs, hours=12):
    now = datetime.now()
    buckets = []
    counts = []
    for offset in range(hours - 1, -1, -1):
        start = (now - timedelta(hours=offset)).replace(minute=0, second=0, microsecond=0)
        buckets.append(start)
        counts.append(0)
    for row in logs or []:
        moment = _parse_ts(row.get("timestamp"))
        if not moment:
            continue
        slot = moment.replace(minute=0, second=0, microsecond=0)
        if slot in buckets:
            counts[buckets.index(slot)] += 1
    return {
        "labels": [_hour_label(item) for item in buckets],
        "counts": counts,
    }


def action_breakdown(logs):
    counts = Counter((row.get("action") or "OTHER").upper() for row in (logs or []))
    ranked = counts.most_common(8)
    return {
        "labels": [item[0] for item in ranked],
        "counts": [item[1] for item in ranked],
    }


def threat_severity(alerts, threat_logs):
    counts = Counter()
    for alert in alerts or []:
        level = (alert.get("severity") or "MEDIUM").upper()
        counts[level] += 1
    for row in threat_logs or []:
        details = (row.get("details") or "").upper()
        if "[CRITICAL]" in details:
            counts["CRITICAL"] += 1
        elif "[HIGH]" in details:
            counts["HIGH"] += 1
        elif "[MEDIUM]" in details:
            counts["MEDIUM"] += 1
        elif "[LOW]" in details:
            counts["LOW"] += 1
        else:
            counts["THREAT"] += 1
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "THREAT"]
    labels = [name for name in order if counts.get(name)]
    return {
        "labels": labels,
        "counts": [counts[name] for name in labels],
    }


def top_destinations(logs, limit=8):
    counts = Counter()
    for row in logs or []:
        dst = (row.get("dst_ip") or "").strip()
        if dst:
            counts[dst] += 1
    ranked = counts.most_common(limit)
    return [{"ip": ip, "count": count} for ip, count in ranked]


def top_rules(logs, limit=8):
    counts = Counter()
    for row in logs or []:
        name = (row.get("rule_name") or "").strip()
        if name:
            counts[name] += 1
    ranked = counts.most_common(limit)
    return [{"name": name, "count": count} for name, count in ranked]


def summarize_blocks(rows):
    by_rule = {}
    for row in rows or []:
        rule = row.get("rule_name") or "unknown"
        by_rule[rule] = by_rule.get(rule, 0) + 1
    return {
        "total": len(rows or []),
        "by_rule": sorted(by_rule.items(), key=lambda item: item[1], reverse=True)[:15],
    }


def build_report(sample=True):
    """Full analyst payload for the dashboard page and API."""
    from core import ips, monitor, reputation

    if sample:
        try:
            record_bandwidth_sample()
        except Exception:
            pass
    logs = database.get_logs(limit=800)
    threat_logs = [row for row in logs if (row.get("action") or "").upper() == "THREAT"]
    block_logs = [
        row for row in logs
        if (row.get("action") or "").upper() in ("BLOCK", "DROP", "THREAT")
    ]
    alerts = ips.get_alerts(100)
    samples = database.recent_traffic_samples(240)
    stats = database.get_log_stats()
    net = monitor.get_network_stats()
    ddos = reputation.get_ddos_stats()
    blocks = summarize_blocks(threat_logs or block_logs)
    return {
        "summary": {
            "connections": len(monitor.get_connections()),
            "blocked": stats.get("blocked", 0),
            "blocked_today": stats.get("today_blocked", 0),
            "threats": len(alerts),
            "events_today": stats.get("today", 0),
            "bytes_sent_fmt": monitor.format_bytes(net.get("bytes_sent") or 0),
            "bytes_recv_fmt": monitor.format_bytes(net.get("bytes_recv") or 0),
            "ddos_blocked": ddos.get("blocked_count", 0),
        },
        "bandwidth": bandwidth_series(samples),
        "events_hourly": events_by_hour(logs),
        "actions": action_breakdown(logs),
        "severity": threat_severity(alerts, threat_logs),
        "top_talkers": top_talkers(logs, limit=8),
        "top_destinations": top_destinations(logs, limit=8),
        "top_rules": top_rules(block_logs, limit=8),
        "blocked_rules": [
            {"name": name, "count": count} for name, count in (blocks.get("by_rule") or [])[:8]
        ],
        "recent_threats": [
            {
                "severity": alert.get("severity") or "MEDIUM",
                "name": alert.get("name") or "Threat",
                "remote_ip": alert.get("remote_ip") or "",
                "detail": alert.get("detail") or "",
                "timestamp": alert.get("timestamp") or "",
            }
            for alert in alerts[:8]
        ],
        "updated": datetime.now().isoformat(timespec="seconds"),
    }
