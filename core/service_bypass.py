"""Leave one device out of Web Filter and Application Control.

A firewall rule names the device in Local IP and turns the exception on.
That source is not sent through the filtered DNS resolver, and Application
Control returns its packets. HTTPS inspection is a separate policy and stays.
"""
import ipaddress
from datetime import datetime

from core.platform import IS_LINUX, run
from db import database

COMMENT = "fguard_svc_bypass"
BYPASS_FILE = "/etc/fguard/service-bypass.txt"
OPEN_DNS = "1.1.1.1"
MAX_SOURCES = 32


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


def check_bypass_rule(rule, aliases=None, groups_on=False):
    """Reject an exception that would match every client or no client."""
    if int(rule.get("skip_filter") or 0) != 1:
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


def bypass_sources(rules, aliases=None, groups_on=False, moment=None):
    """Enabled ALLOW rules that name a device and turn the exception on."""
    found = []
    seen = set()
    moment = moment or datetime.now()
    for rule in rules or []:
        if int(rule.get("enabled") if rule.get("enabled") is not None else 0) != 1:
            continue
        if int(rule.get("skip_filter") or 0) != 1:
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


def dns_bypass_rules(addresses):
    """DNS aimed at the firewall goes to a public resolver. Other DNS is left alone.

    The list is top to bottom. A later insert at position 1 reverses it.
    """
    rules = []
    for address in addresses or []:
        for proto in ("udp", "tcp"):
            rules.append([
                "-s", address, "-p", proto, "--dport", "53",
                "-m", "addrtype", "--dst-type", "LOCAL",
                "-m", "comment", "--comment", COMMENT,
                "-j", "DNAT", "--to-destination", "%s:53" % OPEN_DNS,
            ])
            rules.append([
                "-s", address, "-p", proto, "--dport", "53",
                "-m", "comment", "--comment", COMMENT,
                "-j", "RETURN",
            ])
    return rules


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
    lines = ["# Devices left out of Web Filter and Application Control"]
    lines.extend(addresses or [])
    return "\n".join(lines) + "\n"


def current_sources():
    from core.parity import groups_enabled
    aliases = database.alias_map() if groups_enabled() else {}
    return bypass_sources(database.get_rules(), aliases, groups_enabled())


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
    import os
    try:
        os.makedirs(os.path.dirname(BYPASS_FILE), exist_ok=True)
        with open(BYPASS_FILE, "w", encoding="utf-8") as handle:
            handle.write(bypass_file_body(addresses))
    except OSError:
        return False
    return True


def apply():
    """Install the exception. Safe to call after the filter or the app chain is rebuilt."""
    addresses = current_sources()
    _write_file(addresses)
    if not IS_LINUX:
        return True, "Stored"
    _drop_comment("nat")
    _drop_comment("filter")
    for rule in reversed(dns_bypass_rules(addresses)):
        run(["iptables", "-t", "nat", "-I", "PREROUTING", "1"] + rule)
    ok, _, _ = run(["iptables", "-L", "FGUARD_APPBLK", "-n"])
    if ok:
        for rule in reversed(app_bypass_rules(addresses)):
            run(["iptables", "-I", "FGUARD_APPBLK", "1"] + rule)
    return True, "%d device(s) left out of Web Filter and Application Control" % len(addresses)
