import core.mail_alerts as mail_alerts


class _FakeSMTP:
    instances = []

    def __init__(self, host, port, timeout=15):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.started_tls = False
        self.logged_in = None
        self.sent = None
        _FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def starttls(self):
        self.started_tls = True

    def login(self, user, password):
        self.logged_in = (user, password)

    def sendmail(self, from_addr, to_addrs, message):
        self.sent = (from_addr, list(to_addrs), message)


class _FakeSMTP_SSL(_FakeSMTP):
    pass


def test_smtp_config_reads_settings_page_fields(fresh_db, monkeypatch):
    monkeypatch.setattr(mail_alerts, "database", fresh_db)
    fresh_db.set_setting("smtp_alerts_enabled", "1")
    fresh_db.set_setting("smtp_host", "mail.example")
    fresh_db.set_setting("smtp_port", "587")
    fresh_db.set_setting("smtp_user", "alerts@example")
    fresh_db.set_setting("smtp_password", "secret")
    fresh_db.set_setting("smtp_to", "admin@example")
    fresh_db.set_setting("smtp_from", "fguard@example")
    cfg = mail_alerts.smtp_config()
    assert cfg["enabled"] is True
    assert cfg["host"] == "mail.example"
    assert cfg["to"] == "admin@example"
    assert cfg["from_addr"] == "fguard@example"


def test_send_test_uses_starttls_on_587(fresh_db, monkeypatch):
    monkeypatch.setattr(mail_alerts, "database", fresh_db)
    monkeypatch.setattr(mail_alerts.smtplib, "SMTP", _FakeSMTP)
    monkeypatch.setattr(mail_alerts.smtplib, "SMTP_SSL", _FakeSMTP_SSL)
    _FakeSMTP.instances = []
    fresh_db.set_setting("smtp_host", "mail.example")
    fresh_db.set_setting("smtp_port", "587")
    fresh_db.set_setting("smtp_user", "alerts@example")
    fresh_db.set_setting("smtp_password", "secret")
    fresh_db.set_setting("smtp_to", "admin@example")
    ok, message = mail_alerts.send_test()
    assert ok is True
    assert "admin@example" in message
    smtp = _FakeSMTP.instances[-1]
    assert smtp.started_tls is True
    assert smtp.logged_in == ("alerts@example", "secret")
    assert smtp.sent[0] == "alerts@example"
    assert "FGUARD Test" in smtp.sent[2]


def test_notify_threat_respects_severity_toggles(fresh_db, monkeypatch):
    monkeypatch.setattr(mail_alerts, "database", fresh_db)
    sent = []
    monkeypatch.setattr(
        mail_alerts,
        "_send_async",
        lambda subject, body: sent.append((subject, body)),
    )
    fresh_db.set_setting("smtp_alerts_enabled", "1")
    fresh_db.set_setting("smtp_host", "mail.example")
    fresh_db.set_setting("smtp_to", "admin@example")
    fresh_db.set_setting("alert_critical", "1")
    fresh_db.set_setting("alert_high", "0")
    assert mail_alerts.notify_threat({
        "severity": "HIGH",
        "name": "Port Scan",
        "remote_ip": "1.2.3.4",
        "detail": "20 ports",
        "blocked": True,
        "timestamp": "now",
    }) is False
    assert sent == []
    assert mail_alerts.notify_threat({
        "severity": "CRITICAL",
        "name": "SYN Flood",
        "remote_ip": "1.2.3.4",
        "detail": "flood",
        "blocked": True,
        "timestamp": "now",
    }) is True
    assert sent and "CRITICAL" in sent[0][0]


def test_notify_ddos_and_auth_flags(fresh_db, monkeypatch):
    monkeypatch.setattr(mail_alerts, "database", fresh_db)
    sent = []
    monkeypatch.setattr(
        mail_alerts,
        "_send_async",
        lambda subject, body: sent.append((subject, body)),
    )
    fresh_db.set_setting("smtp_alerts_enabled", "1")
    fresh_db.set_setting("smtp_host", "mail.example")
    fresh_db.set_setting("smtp_to", "admin@example")
    fresh_db.set_setting("alert_ddos", "1")
    fresh_db.set_setting("alert_auth", "0")
    assert mail_alerts.notify_ddos({"ip": "8.8.8.8", "reason": "flood", "timestamp": "now"})
    assert mail_alerts.notify_auth("9.9.9.9", "admin") is False
    assert len(sent) == 1
    assert "DDoS" in sent[0][0]
