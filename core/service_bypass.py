"""Leave one device out of Web Filter, Application Control, or both.

A firewall rule names the device in Local IP. The two boxes are independent.
HTTPS inspection is a separate policy and stays on either way.

Web Filter off, Application Control on: category blocks are skipped, and DNS
from that device still hits the application names. Application Control off:
the app chain returns the device, and its DNS still hits the web categories.
"""
import ipaddress
import os
import signal
from datetime import datetime

from core.platform import IS_LINUX, run
from db import database

COMMENT = "fguard_svc_bypass"
BYPASS_FILE = "/etc/fguard/service-bypass.txt"
OPEN_DNS = "1.1.1.1"
APP_DNS_PORT = 5353
WEB_DNS_PORT = 5354
MAX_SOURCES = 32
_PRIVATE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")


def normalize_source(value):
    """One IPv4 device or network. Empty when the value cannot be used."""
    item = (value or "").strip()
    if not item or item in ("ANY", "*", "0.0.0.0", "0.0.0.0/0"):
        return ""
    if "/" in item:
        network = ipaddress.ip_network(item, strict=False)
        if network.version != 4:
            return ""
        if network.prefixlen < 16:
            raise ValueError("Use one device or a network no larger than a /16")
        return str(network)
    address = ipaddress.ip_address(item)
    if address.version != 4:
        return ""
    return str(address)


def exception_flags(rule):
    """Web Filter and Application Control are chosen separately.

    An older rule that only has skip_filter set drops both.
    """
    has_split = "skip_web" in (rule or {}) or "skip_app" in (rule or {})
    web = int((rule or {}).get("skip_web") or 0) == 1
    app = int((rule or {}).get("skip_app") or 0) == 1
    if not has_split and int((rule or {}).get("skip_filter") or 0) == 1:
        return True, True
    return web, app


def check_bypass_rule(rule, aliases=None, groups_on=False):
    """Reject an exception that would match every client or no client."""
    web, app = exception_flags(rule)
    if not web and not app:
        return
    if (rule.get("action") or "") != "ALLOW":
        raise ValueError("The exception has to be an ALLOW rule")
    if (rule.get("direction") or "") not in ("OUT", "BOTH"):
        raise ValueError("Set direction to OUT or BOTH and put the device in Local IP")
    local = (rule.get("local_ip") or "").strip()
    if local.startswith("@"):
        if not groups_on:
            raise ValueError("Turn on groups before using @GroupName, or write the device address")
        from core.parity import resolve_group
        values = resolve_group(local, aliases or {}, "address")
        if not values:
            raise ValueError("That address group is empty")
        for value in values:
            if not _usable(value):
                raise ValueError("Put the device address in Local IP, for example 192.168.1.40")
        return
    if not _usable(local):
        raise ValueError("Put the device address in Local IP, for example 192.168.1.40")


def _usable(value):
    try:
        return bool(normalize_source(value))
    except ValueError:
        raise


def bypass_sources(rules, aliases=None, groups_on=False, moment=None, kind="web"):
    """Enabled ALLOW rules that name a device and turn that one exception on."""
    found = []
    seen = set()
    moment = moment or datetime.now()
    for rule in rules or []:
        if int(rule.get("enabled") if rule.get("enabled") is not None else 0) != 1:
            continue
        web, app = exception_flags(rule)
        if kind == "app" and not app:
            continue
        if kind != "app" and not web:
            continue
        if (rule.get("action") or "") != "ALLOW":
            continue
        if (rule.get("direction") or "") not in ("OUT", "BOTH"):
            continue
        copies = [rule]
        if groups_on:
            from core.parity import expand_rule, schedule_allows
            try:
                if not schedule_allows(rule.get("schedule") or "", moment):
                    continue
                copies = expand_rule(rule, aliases or {})
            except ValueError:
                continue
        for copy in copies:
            local = (copy.get("local_ip") or "").strip()
            if local.startswith("@"):
                continue
            try:
                address = normalize_source(local)
            except ValueError:
                continue
            if not address or address in seen:
                continue
            seen.add(address)
            found.append(address)
            if len(found) >= MAX_SOURCES:
                return found
    return found


def split_sources(web, app):
    """Devices out of one service, and devices out of both."""
    web_set = set(web or [])
    app_set = set(app or [])
    return (
        [item for item in web or [] if item not in app_set],
        [item for item in app or [] if item not in web_set],
        [item for item in web or [] if item in app_set],
    )


def _private_returns(address, proto):
    """Leave DNS aimed at another internal server on that server."""
    rules = []
    for net in _PRIVATE:
        rules.append([
            "-s", address, "-d", net, "-p", proto, "--dport", "53",
            "-m", "addrtype", "!", "--dst-type", "LOCAL",
            "-m", "comment", "--comment", COMMENT, "-j", "RETURN",
        ])
    return rules


def _redirect_rules(addresses, port):
    rules = []
    for address in addresses or []:
        for proto in ("udp", "tcp"):
            rules.extend(_private_returns(address, proto))
            rules.append([
                "-s", address, "-p", proto, "--dport", "53",
                "-m", "comment", "--comment", COMMENT,
                "-j", "REDIRECT", "--to-ports", str(port),
            ])
    return rules


def _open_rules(addresses):
    """Both services off: the firewall resolver is not used."""
    rules = []
    for address in addresses or []:
        for proto in ("udp", "tcp"):
            rules.extend(_private_returns(address, proto))
            rules.append([
                "-s", address, "-p", proto, "--dport", "53",
                "-m", "addrtype", "--dst-type", "LOCAL",
                "-m", "comment", "--comment", COMMENT,
                "-j", "DNAT", "--to-destination", "%s:53" % OPEN_DNS,
            ])
            rules.append([
                "-s", address, "-p", proto, "--dport", "53",
                "-m", "comment", "--comment", COMMENT, "-j", "RETURN",
            ])
    return rules


def dns_bypass_rules(web_only, app_only, both):
    """Top to bottom. A later insert at position 1 reverses the list.

    Web Filter off keeps the application DNS port. Application Control off
    keeps the web category DNS port.
    """
    return (
        _redirect_rules(web_only, APP_DNS_PORT)
        + _redirect_rules(app_only, WEB_DNS_PORT)
        + _open_rules(both)
    )


def app_bypass_rules(addresses):
    """Application Control returns these sources before it looks at the packet."""
    rules = []
    for address in addresses or []:
        rules.append([
            "-s", address,
            "-m", "comment", "--comment", COMMENT,
            "-j", "RETURN",
        ])
    return rules


def bypass_file_body(addresses):
    lines = ["# Devices left out of Web Filter"]
    lines.extend(addresses or [])
    return "\n".join(lines) + "\n"


def current_sources():
    from core.parity import groups_enabled
    aliases = database.alias_map() if groups_enabled() else {}
    rules = database.get_rules()
    groups_on = groups_enabled()
    return (
        bypass_sources(rules, aliases, groups_on, kind="web"),
        bypass_sources(rules, aliases, groups_on, kind="app"),
    )


def _drop_comment(table):
    command = ["iptables"]
    if table != "filter":
        command += ["-t", table]
    for _ in range(128):
        ok, out, _ = run(command + ["-S"])
        if not ok:
            return
        line = ""
        for item in (out or "").splitlines():
            if COMMENT in item and item.startswith("-A "):
                line = item
                break
        if not line:
            return
        parts = line.split()
        delete = ["iptables"]
        if table != "filter":
            delete += ["-t", table]
        run(delete + ["-D", parts[1]] + parts[2:])


def _write_file(addresses):
    try:
        os.makedirs(os.path.dirname(BYPASS_FILE), exist_ok=True)
        with open(BYPASS_FILE, "w", encoding="utf-8") as handle:
            handle.write(bypass_file_body(addresses))
    except OSError:
        return False
    return True


def _resolver_paths(name):
    return ("/etc/fguard/dns-%s.conf" % name, "/run/fguard-dns-%s.pid" % name)


def _resolver_running(pidfile):
    try:
        pid = int(open(pidfile, encoding="utf-8").read().strip())
    except (OSError, ValueError):
        return 0
    try:
        os.kill(pid, 0)
    except OSError:
        return 0
    return pid


def _stop_resolver(name):
    _conf, pidfile = _resolver_paths(name)
    pid = _resolver_running(pidfile)
    if pid:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    try:
        os.remove(pidfile)
    except OSError:
        pass
    return False


def _resolver_body(port, include_path):
    lines = [
        "port=%d" % int(port),
        "listen-address=0.0.0.0",
        "bind-interfaces",
        "no-resolv",
        "no-hosts",
        "domain-needed",
        "bogus-priv",
        "server=%s" % OPEN_DNS,
    ]
    if include_path and os.path.isfile(include_path):
        lines.append("conf-file=%s" % include_path)
    return "\n".join(lines) + "\n"


def _sync_resolver(name, port, include_path):
    """One extra resolver that keeps a single list. False when it did not start."""
    if not IS_LINUX:
        return False
    conf, pidfile = _resolver_paths(name)
    body = _resolver_body(port, include_path)
    try:
        os.makedirs(os.path.dirname(conf), exist_ok=True)
        current = ""
        if os.path.isfile(conf):
            with open(conf, encoding="utf-8") as handle:
                current = handle.read()
        if current != body or not _resolver_running(pidfile):
            _stop_resolver(name)
            with open(conf, "w", encoding="utf-8") as handle:
                handle.write(body)
            ok, _out, _err = run(["dnsmasq", "--conf-file", conf, "--pid-file", pidfile])
            if not ok:
                return False
    except OSError:
        return False
    return bool(_resolver_running(pidfile))


def _list_paths():
    from core.app_control import APPBLOCK_DNSMASQ
    from core.web_filter import DNSMASQ_FILTER
    return DNSMASQ_FILTER, APPBLOCK_DNSMASQ


def apply():
    """Install the exception. Safe to call after the filter or the app chain is rebuilt."""
    web, app = current_sources()
    web_only, app_only, both = split_sources(web, app)
    _write_file(web)
    if not IS_LINUX:
        return True, "Stored"
    web_file, app_file = _list_paths()
    if web_only:
        if not _sync_resolver("app", APP_DNS_PORT, app_file):
            web_only = []
    else:
        _stop_resolver("app")
    if app_only:
        if not _sync_resolver("web", WEB_DNS_PORT, web_file):
            app_only = []
    else:
        _stop_resolver("web")
    _drop_comment("nat")
    _drop_comment("filter")
    for rule in reversed(dns_bypass_rules(web_only, app_only, both)):
        run(["iptables", "-t", "nat", "-I", "PREROUTING", "1"] + rule)
    ok, _, _ = run(["iptables", "-L", "FGUARD_APPBLK", "-n"])
    if ok:
        for rule in reversed(app_bypass_rules(app_only + both)):
            run(["iptables", "-I", "FGUARD_APPBLK", "1"] + rule)
    return True, "%d device(s) out of Web Filter, %d out of Application Control" % (len(web), len(app))
