"""Send security alerts by SMTP using the Settings → Email fields."""
import smtplib
import threading
from email.mime.text import MIMEText

from db import database


def smtp_config():
    """Read the fields the Email Alerts page saves."""
    port_raw = database.get_setting("smtp_port", "587") or "587"
    try:
        port = int(port_raw)
    except (TypeError, ValueError):
        port = 587
    return {
        "enabled": database.get_setting("smtp_alerts_enabled", "0") == "1",
        "host": (database.get_setting("smtp_host", "") or "").strip(),
        "port": port,
        "user": (database.get_setting("smtp_user", "") or "").strip(),
        "password": database.get_setting("smtp_password", "") or "",
        "to": (database.get_setting("smtp_to", "") or "").strip(),
        "from_addr": (
            (database.get_setting("smtp_from", "") or "").strip()
            or (database.get_setting("smtp_user", "") or "").strip()
            or "fguard@localhost"
        ),
        "alert_critical": database.get_setting("alert_critical", "1") == "1",
        "alert_high": database.get_setting("alert_high", "1") == "1",
        "alert_ddos": database.get_setting("alert_ddos", "1") == "1",
        "alert_auth": database.get_setting("alert_auth", "0") == "1",
    }


def _configured(cfg=None):
    cfg = cfg or smtp_config()
    return bool(cfg["host"] and cfg["to"])


def send_message(subject, body, cfg=None):
    """Send one message. Returns (ok, message)."""
    cfg = cfg or smtp_config()
    if not _configured(cfg):
        return False, "Email not configured"
    message = MIMEText(body or "", "plain", "utf-8")
    message["Subject"] = subject or "FGUARD alert"
    message["From"] = cfg["from_addr"]
    message["To"] = cfg["to"]
    try:
        if cfg["port"] == 465:
            server = smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=15)
        else:
            server = smtplib.SMTP(cfg["host"], cfg["port"], timeout=15)
        with server:
            if cfg["port"] != 465:
                try:
                    server.starttls()
                except smtplib.SMTPException:
                    pass
            if cfg["user"]:
                server.login(cfg["user"], cfg["password"])
            server.sendmail(cfg["from_addr"], [cfg["to"]], message.as_string())
        return True, "Email sent to %s" % cfg["to"]
    except Exception as exc:
        return False, str(exc)


def send_test():
    return send_message(
        "FGUARD Test",
        "Test email from FGUARD.\nIf you received this, mail alerts can reach this address.",
    )


def _severity_allowed(severity, cfg):
    level = (severity or "").upper()
    if level == "CRITICAL":
        return cfg["alert_critical"]
    if level == "HIGH":
        return cfg["alert_high"]
    return False


def _send_async(subject, body):
    threading.Thread(
        target=lambda: send_message(subject, body),
        daemon=True,
    ).start()


def notify_threat(alert):
    """IPS / signature alert from core.ips."""
    cfg = smtp_config()
    if not cfg["enabled"] or not _configured(cfg):
        return False
    if not _severity_allowed(alert.get("severity"), cfg):
        return False
    subject = "FGUARD %s: %s" % (
        (alert.get("severity") or "THREAT").upper(),
        alert.get("name") or "Threat",
    )
    body = "\n".join([
        "FGUARD security alert",
        "Severity: %s" % (alert.get("severity") or ""),
        "Rule: %s" % (alert.get("name") or ""),
        "Source: %s" % (alert.get("remote_ip") or ""),
        "Detail: %s" % (alert.get("detail") or ""),
        "Blocked: %s" % ("yes" if alert.get("blocked") else "no"),
        "Time: %s" % (alert.get("timestamp") or ""),
    ])
    _send_async(subject, body)
    return True


def notify_ddos(event):
    cfg = smtp_config()
    if not cfg["enabled"] or not cfg["alert_ddos"] or not _configured(cfg):
        return False
    subject = "FGUARD DDoS: %s" % (event.get("ip") or "blocked")
    body = "\n".join([
        "FGUARD anti-DDoS alert",
        "Source: %s" % (event.get("ip") or ""),
        "Reason: %s" % (event.get("reason") or ""),
        "Time: %s" % (event.get("timestamp") or ""),
    ])
    _send_async(subject, body)
    return True


def notify_auth(client_ip, username=""):
    cfg = smtp_config()
    if not cfg["enabled"] or not cfg["alert_auth"] or not _configured(cfg):
        return False
    subject = "FGUARD Auth failure"
    body = "\n".join([
        "FGUARD authentication failure",
        "Source: %s" % (client_ip or ""),
        "Username: %s" % (username or ""),
    ])
    _send_async(subject, body)
    return True


_started = False


def start():
    """Hook IPS and DDoS so Settings → Email Alerts actually send mail."""
    global _started
    if _started:
        return
    _started = True
    try:
        from core import ips
        ips.register_callback(notify_threat)
    except Exception:
        pass
    try:
        from core import reputation
        reputation.register_ddos_callback(notify_ddos)
    except Exception:
        pass
