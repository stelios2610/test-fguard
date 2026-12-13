"""Traffic security for forwarded client flows.

Suricata inspects LAN-to-WAN traffic and fails open if it stops. Category
lists are enforced in DNS. Download antivirus scans files Suricata extracts.
HTTPS inspection stays off until an administrator confirms it.
"""
import ipaddress
import json
import os
import re
import time
import urllib.parse
import urllib.request
from datetime import datetime

from core.platform import IS_LINUX, is_root, run

QUEUE_NUM = 0
EVE_PATH = "/var/log/suricata/fguard-eve.json"
SURICATA_YAML = "/etc/suricata/fguard-ips.yaml"
RULES_DIR = "/var/lib/suricata/fguard"
APP_RULES = os.path.join(RULES_DIR, "fguard-apps.rules")
CATEGORY_DNS = "/etc/dnsmasq.d/fguard-categories.conf"
CERT_DNS = "/etc/dnsmasq.d/fguard-certificate.conf"
BLOCK_NAMES = "/etc/fguard/tls-block-names.txt"
OUR_ADDRESSES = "/etc/fguard/tls-our-addresses.txt"
FILESTORE = "/var/lib/suricata/fguard-files"
TLS_DIR = "/etc/fguard/tls-inspect"
TLS_CONTENT = "/var/log/fguard-tls-content"
SIGNATURE_URL = "https://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz"
SIGNATURE_RULES = os.path.join(RULES_DIR, "fguard-signatures.rules")
APPID_RULES = os.path.join(RULES_DIR, "fguard-appid.rules")
HTTPS_CATEGORY_RULES = os.path.join(RULES_DIR, "fguard-https-categories.rules")
CATEGORY_DOMAINS = os.path.join(RULES_DIR, "category-domains.txt")
MAX_DOMAINS = 20000
MAX_FEED_BYTES = 5 * 1024 * 1024

CATEGORY_FEEDS = {
    "Malware": "https://raw.githubusercontent.com/blocklistproject/Lists/master/malware.txt",
    "Phishing": "https://raw.githubusercontent.com/blocklistproject/Lists/master/phishing.txt",
    "Adult": "https://raw.githubusercontent.com/blocklistproject/Lists/master/porn.txt",
    "Gambling": "https://raw.githubusercontent.com/blocklistproject/Lists/master/gambling.txt",
    "Social": "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social/hosts",
    "Proxy": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-vpn-proxy-bypass.txt",
    "Peer": "https://raw.githubusercontent.com/blocklistproject/Lists/master/torrent.txt",
}
# Same names as the web blocker categories. A category left off there stays open here.
FEED_CATEGORY = {
    "Malware": "Malware",
    "Phishing": "Phishing",
    "Adult": "Adult Content",
    "Gambling": "Gambling",
    "Social": "Social Media",
    "Proxy": "Anonymizers",
    "Peer": "Peer-to-peer",
}

TLS_BYPASS = (
    "windowsupdate.com",
    "microsoft.com",
    "office.com",
    "live.com",
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "google.com",
    "gstatic.com",
    "googleapis.com",
    "digicert.com",
    "letsencrypt.org",
    "sectigo.com",
    "paypal.com",
    "stripe.com",
    "nbg.gr",
    "alpha.gr",
    "eurobank.gr",
    "piraeusbank.gr",
    "ubuntu.com",
    "mozilla.org",
    "microsoftonline.com",
    "office365.com",
    "windows.com",
    "windows.net",
    "msftconnecttest.com",
)

# Site-to-site and carrier NAT stay on the real path. Inspection and the
# signature queue must not sit in front of them.
PRIVATE_NETS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
)

# Category feeds match a name and every name under it. These must never be
# blackholed, or Windows and normal browsing look like a dead line.
DNS_KEEP = TLS_BYPASS + (
    "cloudflare.com",
)

INSPECTION_CA_CONFIG = """[req]
distinguished_name=req_dn
x509_extensions=v3_ca
prompt=no
[req_dn]
CN=FGUARD TLS Inspect
[v3_ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
"""

_DOMAIN = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
_reader_started = False


def home_net(cidrs):
    cleaned = [c for c in (cidrs or []) if c and "/" in c]
    if not cleaned:
        cleaned = ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]
    return "[" + ",".join(cleaned) + "]"


def render_suricata_yaml(cidrs, interfaces, file_store=False, rule_files=None):
    ifaces = [name for name in (interfaces or []) if name]
    if not ifaces:
        ifaces = ["eth1"]
    af = []
    for index, name in enumerate(ifaces, start=1):
        af.append(
            "  - interface: %s\n    cluster-id: %d\n    cluster-type: cluster_flow\n    defrag: yes"
            % (name, 98 + index)
        )
    files = ""
    if file_store:
        files = (
            "  - file-store:\n"
            "      version: 2\n"
            "      enabled: yes\n"
            "      dir: %s\n"
            "      write-fileinfo: yes\n" % FILESTORE
        )
    return (
        "%%YAML 1.1\n---\n"
        "vars:\n  address-groups:\n"
        "    HOME_NET: \"%s\"\n"
        "    EXTERNAL_NET: \"!$HOME_NET\"\n"
        # Emerging Threats / ET Open rules expect these aliases.
        "    HTTP_SERVERS: \"$HOME_NET\"\n"
        "    SMTP_SERVERS: \"$HOME_NET\"\n"
        "    SQL_SERVERS: \"$HOME_NET\"\n"
        "    DNS_SERVERS: \"$HOME_NET\"\n"
        "    TELNET_SERVERS: \"$HOME_NET\"\n"
        "    AIM_SERVERS: \"$EXTERNAL_NET\"\n"
        "    DC_SERVERS: \"$HOME_NET\"\n"
        "    DNP3_SERVER: \"$HOME_NET\"\n"
        "    DNP3_CLIENT: \"$HOME_NET\"\n"
        "    MODBUS_CLIENT: \"$HOME_NET\"\n"
        "    MODBUS_SERVER: \"$HOME_NET\"\n"
        "    ENIP_CLIENT: \"$HOME_NET\"\n"
        "    ENIP_SERVER: \"$HOME_NET\"\n"
        "  port-groups:\n"
        "    HTTP_PORTS: \"80\"\n"
        "    SHELLCODE_PORTS: \"!80\"\n"
        "    ORACLE_PORTS: 1521\n"
        "    SSH_PORTS: 22\n"
        "    DNP3_PORTS: 20000\n"
        "    MODBUS_PORTS: 502\n"
        "    FILE_DATA_PORTS: \"[$HTTP_PORTS,110,143]\"\n"
        "    FTP_PORTS: 21\n"
        "    GENEVE_PORTS: 6081\n"
        "    VXLAN_PORTS: 4789\n"
        "    TEREDO_PORTS: 3544\n"
        "af-packet:\n%s\n"
        "nfq:\n  mode: accept\n  fail-open: yes\n"
        "classification-file: /etc/suricata/classification.config\n"
        "reference-config-file: /etc/suricata/reference.config\n"
        "default-rule-path: %s\n"
        "rule-files:\n%s"
        "outputs:\n"
        "  - eve-log:\n"
        "      enabled: yes\n"
        "      filetype: regular\n"
        "      filename: %s\n"
        "      types:\n        - alert\n        - flow\n        - fileinfo\n"
        "%s"
        % (
            home_net(cidrs),
            "\n".join(af),
            RULES_DIR,
            "".join("  - %s\n" % name for name in (rule_files or ["fguard-apps.rules"])),
            EVE_PATH,
            files,
        )
    )


def nfqueue_rules(lan_ifaces, wan_iface):
    """FORWARD rules that send client traffic to Suricata and fail open."""
    rules = []
    wan = (wan_iface or "").strip()
    for lan in lan_ifaces or []:
        lan = (lan or "").strip()
        if not lan or lan == wan:
            continue
        base = ["-i", lan]
        if wan:
            base += ["-o", wan]
        rules.append(base + [
            "-j", "NFQUEUE", "--queue-num", str(QUEUE_NUM), "--queue-bypass",
            "-m", "comment", "--comment", "fguard_traffic_ips",
        ])
    return rules


def render_app_rules(apps):
    """Suricata drop rules for application server names."""
    lines = ["# FGUARD application drops. Generated. Do not edit."]
    sid = 9100001
    for app in apps or []:
        name = str(app.get("name") or "app").replace('"', "")
        for domain in app.get("domains") or []:
            domain = str(domain).strip().lower().rstrip(".")
            if len(domain) < 7 or "." not in domain:
                continue
            lines.append(
                'drop tls any any -> any any (msg:"FGUARD %s"; tls.sni; content:"%s"; '
                "nocase; sid:%d; rev:1;)" % (name, domain, sid)
            )
            sid += 1
    lines.append("")
    return "\n".join(lines)


def parse_eve_line(line):
    """Return a normalized alert or file event, or None."""
    try:
        event = json.loads(line)
    except Exception:
        return None
    if not isinstance(event, dict):
        return None
    kind = event.get("event_type")
    if kind == "alert":
        alert = event.get("alert") or {}
        return {
            "kind": "alert",
            "src_ip": event.get("src_ip") or "",
            "dst_ip": event.get("dest_ip") or "",
            "src_port": event.get("src_port"),
            "dst_port": event.get("dest_port"),
            "signature": alert.get("signature") or "Suricata alert",
            "category": alert.get("category") or "",
            "severity": alert.get("severity") or 3,
            "action": (alert.get("action") or "allowed"),
        }
    if kind == "fileinfo":
        return {
            "kind": "file",
            "src_ip": event.get("src_ip") or "",
            "filename": (event.get("fileinfo") or {}).get("filename") or "",
            "stored": event.get("stored") or False,
            "sha256": (event.get("fileinfo") or {}).get("sha256") or "",
        }
    if kind == "flow":
        return {
            "kind": "flow",
            "src_ip": event.get("src_ip") or "",
            "dst_ip": event.get("dest_ip") or "",
            "app": event.get("app_proto") or "",
        }
    return None


def parse_domain_list(text, limit=None):
    """Domains from a hosts file or a list of URLs."""
    found = []
    seen = set()
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        if "://" in line:
            host = urllib.parse.urlparse(line).hostname or ""
        else:
            parts = line.split()
            if not parts:
                continue
            host = parts[-1]
        host = host.strip(".").lower()
        if host.startswith("www."):
            host = host[4:]
        if not _DOMAIN.match(host) or host in seen:
            continue
        seen.add(host)
        found.append(host)
        if len(found) >= (MAX_DOMAINS if limit is None else limit):
            break
    return found


def dnsmasq_lines(domains):
    lines = ["# FGUARD category feed. Generated."]
    for domain in domains:
        lines.append("address=/%s/0.0.0.0" % domain)
        lines.append("address=/%s/::" % domain)
    lines.append("")
    return "\n".join(lines)


def certificate_dns_lines(domains, address):
    """Send a blocked name to the firewall so the browser can see its certificate."""
    lines = ["# Blocked names are answered with the firewall address."]
    ip = str(address or "").strip()
    seen = set()
    for domain in domains or []:
        name = str(domain or "").strip().lower().rstrip(".")
        if not name or name in seen or not ip:
            continue
        seen.add(name)
        lines.append("address=/%s/%s" % (name, ip))
    lines.append("")
    return "\n".join(lines)


def parse_iface_ipv4(text):
    """First IPv4 address in `ip addr` output."""
    for line in str(text or "").splitlines():
        parts = line.split()
        if "inet" not in parts:
            continue
        ip = parts[parts.index("inet") + 1].split("/")[0]
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        return ip
    return ""


def own_redirect_rules(lan_iface, addresses, port=8443):
    """Catch HTTPS aimed at the firewall itself. The private bypass would otherwise skip it."""
    rules = []
    for lan in lan_ifaces(lan_iface):
        for ip in addresses or []:
            rules.append([
                "-i", lan, "-p", "tcp", "-d", str(ip), "--dport", "443",
                "-m", "comment", "--comment", "fguard_tls_cert",
                "-j", "REDIRECT", "--to-ports", str(port),
            ])
    return rules


def guest_dns_rules(networks, resolver="1.1.1.1"):
    """Guest DNS skips the firewall answer and resolves the real site."""
    rules = []
    for net in networks or []:
        for proto in ("udp", "tcp"):
            rules.append([
                "-s", net, "-p", proto, "--dport", "53",
                "-m", "comment", "--comment", "fguard_tls_guest_dns",
                "-j", "DNAT", "--to-destination", "%s:53" % resolver,
            ])
    return rules


def fetch_feed(url, limit=MAX_FEED_BYTES):
    if not str(url).startswith("https://"):
        raise ValueError("category feed must be https")
    request = urllib.request.Request(url, headers={"User-Agent": "FGUARD"})
    with urllib.request.urlopen(request, timeout=30) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        data = data[:limit]
    return data.decode("utf-8", errors="ignore")


def parse_proc_net_dev(text):
    stats = {}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        name, rest = line.split(":", 1)
        name = name.strip()
        cols = rest.split()
        if len(cols) < 9:
            continue
        stats[name] = {"rx_bytes": int(cols[0]), "tx_bytes": int(cols[8])}
    return stats


def interface_rates(before, after, seconds):
    seconds = float(seconds or 0)
    if seconds <= 0:
        return {}
    rates = {}
    for name, end in (after or {}).items():
        start = (before or {}).get(name)
        if not start:
            continue
        rx = max(0, end["rx_bytes"] - start["rx_bytes"])
        tx = max(0, end["tx_bytes"] - start["tx_bytes"])
        rates[name] = {
            "rx_mbps": round(rx * 8 / seconds / 1_000_000, 2),
            "tx_mbps": round(tx * 8 / seconds / 1_000_000, 2),
        }
    return rates


def summarize_blocks(rows):
    by_rule = {}
    by_src = {}
    for row in rows or []:
        rule = row.get("rule_name") or "unknown"
        src = row.get("src_ip") or ""
        by_rule[rule] = by_rule.get(rule, 0) + 1
        if src:
            by_src[src] = by_src.get(src, 0) + 1
    return {
        "total": len(rows or []),
        "by_rule": sorted(by_rule.items(), key=lambda item: item[1], reverse=True)[:15],
        "by_src": sorted(by_src.items(), key=lambda item: item[1], reverse=True)[:15],
    }


def tls_plan(enabled, confirmed):
    """HTTPS inspection does not start unless the administrator confirms it."""
    if not enabled:
        return {"enabled": False, "reason": "off"}
    if not confirmed:
        raise ValueError("Confirm HTTPS inspection before enabling it. Clients must trust the firewall CA.")
    return {
        "enabled": True,
        "ca_cert": os.path.join(TLS_DIR, "ca.crt"),
        "ca_key": os.path.join(TLS_DIR, "ca.key"),
        "listen_port": 8443,
        "bypass": list(TLS_BYPASS),
    }


def parse_tls_exclusions(text):
    """IPv4 addresses and networks that skip HTTPS inspection. One per line."""
    found = []
    seen = set()
    for raw in str(text or "").replace(",", "\n").splitlines():
        item = raw.strip()
        if not item or item.startswith("#"):
            continue
        try:
            if "/" in item:
                network = ipaddress.ip_network(item, strict=False)
                if network.version != 4:
                    raise ValueError
                normalized = str(network)
            else:
                address = ipaddress.ip_address(item)
                if address.version != 4:
                    raise ValueError
                normalized = str(address)
        except ValueError:
            raise ValueError("Use an IPv4 address, for example 192.168.0.40")
        if normalized in seen:
            continue
        seen.add(normalized)
        found.append(normalized)
        if len(found) > 32:
            raise ValueError("At most 32 excluded devices")
    return found


def tls_source_redirect_rules(port=8443):
    """Redirect private clients on any interface. The LAN port name is often wrong."""
    rules = []
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"):
        rules.append([
            "-p", "tcp", "-s", net, "--dport", "443",
            "-m", "comment", "--comment", "fguard_tls_inspect",
            "-j", "REDIRECT", "--to-ports", str(port),
        ])
    return rules


def tls_global_raw_rules():
    """Drop HTTP/3 and IPv6 web from every port, not only the named LAN port.

    A phone that still has an IPv6 or HTTP/3 path shows the site's own certificate.
    """
    v4 = []
    for net in PRIVATE_NETS:
        v4.append([
            "-p", "udp", "-d", net, "--dport", "443",
            "-m", "comment", "--comment", "fguard_tls_raw", "-j", "RETURN",
        ])
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"):
        v4.append([
            "-p", "udp", "-s", net, "--dport", "443",
            "-m", "comment", "--comment", "fguard_tls_raw", "-j", "DROP",
        ])
    v6 = []
    for net in ("fc00::/7", "fe80::/10"):
        for proto in ("tcp", "udp"):
            v6.append([
                "-p", proto, "-d", net, "--dport", "443",
                "-m", "comment", "--comment", "fguard_tls_raw", "-j", "RETURN",
            ])
    for proto in ("udp", "tcp"):
        v6.append([
            "-p", proto, "--dport", "443",
            "-m", "comment", "--comment", "fguard_tls_raw", "-j", "DROP",
        ])
    return v4, v6


def tls_exclude_rules(lan_iface, addresses):
    """Rules that let these sources keep their own HTTPS connection."""
    nat_rules = []
    filter_rules = []
    lans = lan_ifaces(lan_iface)
    if not lans:
        return nat_rules, filter_rules
    for address in addresses or []:
        nat_rules.append([
            "-p", "tcp", "-s", address, "--dport", "443",
            "-m", "comment", "--comment", "fguard_tls_exclude", "-j", "RETURN",
        ])
        filter_rules.append([
            "-p", "udp", "-s", address, "--dport", "443",
            "-m", "comment", "--comment", "fguard_tls_exclude", "-j", "ACCEPT",
        ])
    for lan in lans:
        for address in addresses or []:
            nat_rules.append([
                "-i", lan, "-p", "tcp", "-s", address, "--dport", "443",
                "-m", "comment", "--comment", "fguard_tls_exclude", "-j", "RETURN",
            ])
            filter_rules.append([
                "-i", lan, "-p", "udp", "-s", address, "--dport", "443",
                "-m", "comment", "--comment", "fguard_tls_exclude", "-j", "ACCEPT",
            ])
    return nat_rules, filter_rules


def category_domain_safe(domain):
    """False when a feed entry would blackhole a name the network needs."""
    name = str(domain or "").strip().lower().rstrip(".")
    if not name:
        return False
    for protected in DNS_KEEP:
        if name == protected or protected.endswith("." + name):
            return False
    return True


def lan_ifaces(value):
    """One interface, a comma-separated list, or a list of names."""
    if isinstance(value, (list, tuple)):
        items = value
    else:
        items = str(value or "").split(",")
    found = []
    for item in items:
        name = str(item or "").strip()
        if name and name not in found:
            found.append(name)
    return found


def inspection_ifaces(lan_value, vlans=None):
    """The configured LAN, plus VLAN interfaces in the LAN zone.

    A guest or optional VLAN is not included. Clients there keep the real certificate.
    """
    found = lan_ifaces(lan_value)
    for row in vlans or []:
        if str(row.get("enabled", 1)) in ("0", "False", "false"):
            continue
        if str(row.get("zone") or "").strip().upper() != "LAN":
            continue
        parent = str(row.get("parent_interface") or "").strip()
        vid = str(row.get("vlan_id") or "").strip()
        if not parent or not vid.isdigit():
            continue
        name = "%s.%s" % (parent, int(vid))
        if name not in found:
            found.append(name)
    return found


def feed_kept(feed_name, enabled_map):
    """False when the matching web blocker category is turned off."""
    category = FEED_CATEGORY.get(feed_name)
    if not category:
        return False
    return bool((enabled_map or {}).get(category, True))


def domains_overlap(left, right):
    """True when one name would also catch the other in DNS or TLS."""
    left = str(left or "").strip().lower().rstrip(".")
    right = str(right or "").strip().lower().rstrip(".")
    if not left or not right:
        return False
    return left == right or left.endswith("." + right) or right.endswith("." + left)


def domain_left_open(domain, open_names):
    """True when the web blocker left this name, or a name under it, open."""
    return any(domains_overlap(domain, item) for item in (open_names or []))


def guest_networks(vlans):
    """Subnets of VLANs marked as guest. They stay off HTTPS inspection."""
    found = []
    for row in vlans or []:
        if str(row.get("enabled", 1)) in ("0", "False", "false"):
            continue
        label = " ".join([
            str(row.get("name") or ""),
            str(row.get("description") or ""),
        ]).lower()
        if "guest" not in label and "επισκεπ" not in label and "visitor" not in label:
            continue
        ip = str(row.get("ip_address") or "").strip()
        mask = str(row.get("netmask") or "255.255.255.0").strip() or "255.255.255.0"
        if not ip:
            continue
        try:
            net = str(ipaddress.ip_network("%s/%s" % (ip, mask), strict=False))
        except ValueError:
            continue
        if net not in found:
            found.append(net)
    return found


def guest_bypass_rules(lan_iface, networks):
    """Let these sources keep the site certificate, on whichever port they arrive."""
    del lan_iface
    rules = []
    for net in networks or []:
        for proto in ("tcp", "udp"):
            rules.append([
                "-p", proto, "-s", net, "--dport", "443",
                "-m", "comment", "--comment", "fguard_tls_guest", "-j", "RETURN",
            ])
    return rules


def tls_private_rules(lan_iface):
    """Leave HTTPS to other private networks on the real certificate."""
    nat_rules = []
    filter_rules = []
    for lan in lan_ifaces(lan_iface):
        for net in PRIVATE_NETS:
            nat_rules.append([
                "-i", lan, "-p", "tcp", "-d", net, "--dport", "443",
                "-m", "comment", "--comment", "fguard_tls_private", "-j", "RETURN",
            ])
            filter_rules.append([
                "-i", lan, "-p", "udp", "-d", net, "--dport", "443",
                "-m", "comment", "--comment", "fguard_quic_private", "-j", "ACCEPT",
            ])
    return nat_rules, filter_rules


def tls_ipv6_rules(lan_iface):
    """Send LAN web traffic that left on IPv6 back to IPv4.

    Inspection redirects IPv4 only. A browser that reaches the site over IPv6
    or HTTP/3 keeps the site's own certificate, so the warning never appears.
    Private and tunnel destinations stay on IPv6.
    """
    rules = []
    for lan in lan_ifaces(lan_iface):
        for net in ("fc00::/7", "fe80::/10"):
            for proto in ("tcp", "udp"):
                rules.append([
                    "-i", lan, "-p", proto, "-d", net, "--dport", "443",
                    "-m", "comment", "--comment", "fguard_tls_ipv6", "-j", "RETURN",
                ])
        for iface in ("tun+", "wg+", "ipsec+", "vti+"):
            for proto in ("tcp", "udp"):
                rules.append([
                    "-i", lan, "-o", iface, "-p", proto, "--dport", "443",
                    "-m", "comment", "--comment", "fguard_tls_ipv6", "-j", "RETURN",
                ])
        rules.append([
            "-i", lan, "-p", "udp", "--dport", "443",
            "-m", "comment", "--comment", "fguard_tls_ipv6", "-j", "DROP",
        ])
        rules.append([
            "-i", lan, "-p", "tcp", "--dport", "443",
            "-m", "comment", "--comment", "fguard_tls_ipv6", "-j", "REJECT",
            "--reject-with", "tcp-reset",
        ])
    return rules


def tls_nft_script(guest_nets=None, exclude=None):
    """Catch private clients on every port. The nft command may be missing; iptables does the same."""
    def safe_nets(items):
        found = []
        for item in items or []:
            text = str(item).strip()
            if re.match(r"^[0-9.]+(?:/[0-9]+)?$", text):
                found.append(text)
        return found

    lines = [
        "table inet fguard_tls {",
        "  chain pre {",
        "    type filter hook prerouting priority -300; policy accept;",
        "    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 } udp dport 443 return",
        "    ip6 daddr { fc00::/7, fe80::/10 } tcp dport 443 return",
        "    ip6 daddr { fc00::/7, fe80::/10 } udp dport 443 return",
    ]
    for net in safe_nets(guest_nets) + safe_nets(exclude):
        lines.append("    ip saddr %s udp dport 443 return" % net)
    lines += [
        "    udp dport 443 drop",
        "    meta nfproto ipv6 tcp dport 443 drop",
        "    meta nfproto ipv6 udp dport 443 drop",
        "  }",
        "  chain natpre {",
        "    type nat hook prerouting priority dstnat; policy accept;",
        "    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 } tcp dport 443 return",
    ]
    for net in safe_nets(guest_nets) + safe_nets(exclude):
        lines.append("    ip saddr %s tcp dport 443 return" % net)
    lines += [
        "    ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } tcp dport 443 redirect to :8443",
        "  }",
        "}",
    ]
    return "\n".join(lines) + "\n"


def tls_raw_rules(lan_iface):
    """Block HTTP/3 and IPv6 web before an old flow can skip the filter table."""
    rules_v4 = []
    rules_v6 = []
    for lan in lan_ifaces(lan_iface):
        for net in PRIVATE_NETS:
            rules_v4.append([
                "-i", lan, "-p", "udp", "-d", net, "--dport", "443",
                "-m", "comment", "--comment", "fguard_tls_raw", "-j", "RETURN",
            ])
        rules_v4.append([
            "-i", lan, "-p", "udp", "--dport", "443",
            "-m", "comment", "--comment", "fguard_tls_raw", "-j", "DROP",
        ])
        for net in ("fc00::/7", "fe80::/10"):
            for proto in ("tcp", "udp"):
                rules_v6.append([
                    "-i", lan, "-p", proto, "-d", net, "--dport", "443",
                    "-m", "comment", "--comment", "fguard_tls_raw", "-j", "RETURN",
                ])
        for proto in ("udp", "tcp"):
            rules_v6.append([
                "-i", lan, "-p", proto, "--dport", "443",
                "-m", "comment", "--comment", "fguard_tls_raw", "-j", "DROP",
            ])
    return rules_v4, rules_v6


# Mail, printing, and RDP. Both directions: the request and the reply.
_OFFICE_TCP = "25,110,139,143,445,465,515,587,631,993,995,3389,5357,9100"
_OFFICE_UDP = "137,138,161,3702,3389,5353"
# iptables -m multiport accepts at most 15 ports in one match.
_MULTIPORT_MAX = 15


def parse_ips_exempt_ports(text):
    """TCP ports an administrator adds so DNAT services skip IPS and the block list."""
    ports = []
    for raw in re.split(r"[\s,;]+", str(text or "").strip()):
        if not raw:
            continue
        if not raw.isdigit():
            raise ValueError("IPS exempt ports must be numbers from 1 to 65535")
        port = int(raw)
        if port < 1 or port > 65535:
            raise ValueError("IPS exempt ports must be numbers from 1 to 65535")
        if port not in ports:
            ports.append(port)
    return ports


def format_port_chunks(ports):
    cleaned = sorted({int(port) for port in ports})
    return [
        ",".join(str(port) for port in cleaned[index:index + _MULTIPORT_MAX])
        for index in range(0, len(cleaned), _MULTIPORT_MAX)
    ]


def custom_ips_exempt_ports():
    try:
        from db import database
        return parse_ips_exempt_ports(database.get_setting("ips_exempt_tcp", "") or "")
    except Exception:
        return []


def office_tcp_ports():
    built_in = [int(port) for port in _OFFICE_TCP.split(",") if port]
    return sorted(set(built_in + custom_ips_exempt_ports()))


def office_udp_ports():
    return [int(port) for port in _OFFICE_UDP.split(",") if port]


def office_port_rules():
    """Mail, printers, RDP, and saved IPS exempt ports never enter the queue or block list."""
    rules = []
    for proto, ports in (("tcp", office_tcp_ports()), ("udp", office_udp_ports())):
        for chunk in format_port_chunks(ports):
            rules.append(["-p", proto, "-m", "multiport", "--dports", chunk, "-j", "RETURN"])
            rules.append(["-p", proto, "-m", "multiport", "--sports", chunk, "-j", "RETURN"])
    return rules


def ips_passthrough_rules():
    """Inside FGUARD_IPS these return to FORWARD. Private sites stay clear."""
    rules = []
    for net in PRIVATE_NETS:
        rules.append(["-d", net, "-j", "RETURN"])
    for iface in ("tun+", "wg+", "ipsec+", "vti+"):
        rules.append(["-o", iface, "-j", "RETURN"])
    rules.extend(office_port_rules())
    return rules


def apply_ips_exempt_ports(text):
    """Save custom TCP ports and rebuild IPS / block passthrough while those services are on."""
    from db import database
    ports = parse_ips_exempt_ports(text)
    database.set_setting("ips_exempt_tcp", ",".join(str(port) for port in ports))
    if not IS_LINUX or not is_root():
        return True, "Saved %d IPS exempt ports" % len(ports)
    if database.get_setting("traffic_ips_enabled", "0") == "1":
        wan = database.get_setting("wan_interface", "") or ""
        lan = database.get_setting("lan_interface", "") or ""
        lans = [item.strip() for item in lan.split(",") if item.strip()]
        ifaces = list(lans)
        if wan and wan not in ifaces:
            ifaces.append(wan)
        from core.parity import custom_ifaces, custom_scope_enabled
        _drop_ips_chain()
        if custom_scope_enabled():
            _install_ips_chain(custom_ifaces(), "")
        else:
            _install_ips_chain(lans, wan)
    ok, _, _ = run(["iptables", "-L", "FGUARD_BLOCK", "-n"])
    if ok:
        _install_block_chain()
    return True, "Saved %d IPS exempt ports" % len(ports)


def ips_jump_rules(lan_ifaces, wan_iface):
    """Send LAN to WAN into the IPS chain. The chain skips private networks."""
    rules = []
    wan = (wan_iface or "").strip()
    for lan in lan_ifaces or []:
        lan = (lan or "").strip()
        if not lan or lan == wan:
            continue
        base = ["-i", lan]
        if wan:
            base += ["-o", wan]
        rules.append(base + [
            "-m", "comment", "--comment", "fguard_traffic_ips", "-j", "FGUARD_IPS",
        ])
    return rules


def ensure_inspection_ca(key_path, cert_path):
    """Create a CA clients can actually trust. A plain certificate cannot sign sites."""
    if os.path.isfile(cert_path) and os.path.isfile(key_path):
        ok, out, _ = run(["openssl", "x509", "-in", cert_path, "-noout", "-text"], timeout=15)
        if ok and "CA:TRUE" in (out or ""):
            return True, ""
    os.makedirs(os.path.dirname(cert_path), exist_ok=True)
    config = cert_path + ".cnf"
    with open(config, "w", encoding="utf-8") as handle:
        handle.write(INSPECTION_CA_CONFIG)
    ok, _, err = run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", key_path, "-out", cert_path,
        "-days", "3650", "-config", config, "-extensions", "v3_ca",
    ], timeout=30)
    try:
        os.remove(config)
    except OSError:
        pass
    if not ok:
        return False, err or "could not create the inspection CA"
    os.chmod(key_path, 0o600)
    return True, ""


def inspection_command(plan):
    """The policy engine. sslsplit is not the listener any more."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    venv = os.path.join(root, "venv", "bin", "python")
    python = venv if os.path.isfile(venv) else "python3"
    command = [
        python, "-m", "core.tls_dispatch",
        "--port", str(plan["listen_port"]),
        "--ca-key", plan["ca_key"],
        "--ca-cert", plan["ca_cert"],
    ]
    if plan.get("scan_downloads"):
        command.append("--scan-downloads")
    return command, root


def sslsplit_command(plan):
    command = [
        "sslsplit", "-D",
        "-k", plan["ca_key"],
        "-c", plan["ca_cert"],
        "-P",
        "-l", "/var/log/fguard-tls.log",
    ]
    if plan.get("content_log"):
        command += ["-S", plan["content_log"]]
    command += ["ssl", "0.0.0.0", str(plan["listen_port"])]
    return command


def record_eve_line(line):
    """Store one Suricata event in the firewall log. Returns True when stored."""
    event = parse_eve_line(line)
    if not event:
        return False
    from db import database
    if event["kind"] == "file" and database.get_setting("traffic_av_enabled", "0") == "1":
        folder = os.path.realpath(FILESTORE)
        candidate = os.path.realpath(os.path.join(folder, event.get("sha256") or ""))
        if candidate.startswith(folder + os.sep) and os.path.isfile(candidate):
            from core import gateway_av
            clean, threat = gateway_av.scan_file(candidate)
            if not clean:
                database.add_log(
                    "BLOCK", src_ip=event.get("src_ip") or "", rule_name="ClamAV",
                    details="Download blocked: %s" % (threat or event.get("filename") or "malware"),
                )
                return True
        return False
    if event["kind"] == "alert" and str(event.get("signature") or "").startswith(("FGUARD app ", "FGUARD proto ")):
        database.add_log(
            "APP", src_ip=event["src_ip"], dst_ip=event["dst_ip"],
            rule_name=event["signature"][:180], details="Application identified",
        )
        return True
    if event["kind"] != "alert":
        return False
    database.add_log(
        "THREAT",
        direction="IN",
        src_ip=event["src_ip"],
        dst_ip=event["dst_ip"],
        src_port=event["src_port"],
        dst_port=event["dst_port"],
        rule_name=event["signature"][:180],
        details="Suricata %s severity %s" % (event["action"], event["severity"]),
    )
    return True


def _drop_nfqueue_rules():
    for _ in range(32):
        ok, out, _ = run(["iptables", "-S", "FORWARD"])
        if not ok or "fguard_traffic_ips" not in (out or ""):
            return
        for line in out.splitlines():
            if "fguard_traffic_ips" not in line or not line.startswith("-A FORWARD "):
                continue
            run(["iptables", "-D", "FORWARD"] + line.split()[2:])
            break


def _drop_ips_chain():
    _drop_nfqueue_rules()
    run(["iptables", "-F", "FGUARD_IPS"])
    run(["iptables", "-X", "FGUARD_IPS"])


def _install_ips_chain(lan_ifaces, wan_iface):
    run(["iptables", "-N", "FGUARD_IPS"])
    run(["iptables", "-F", "FGUARD_IPS"])
    for rule in ips_passthrough_rules():
        run(["iptables", "-A", "FGUARD_IPS"] + rule)
    run([
        "iptables", "-A", "FGUARD_IPS",
        "-j", "NFQUEUE", "--queue-num", str(QUEUE_NUM), "--queue-bypass",
    ])
    for rule in ips_jump_rules(lan_ifaces, wan_iface):
        run(["iptables", "-I", "FORWARD", "1"] + rule)


def package_install_argv(packages):
    """apt-get command that downloads a missing program. Names stay package names."""
    if isinstance(packages, str):
        packages = [packages]
    cleaned = []
    for package in packages:
        if not re.fullmatch(r"[a-z0-9][a-z0-9.+-]*", str(package or "")):
            raise ValueError("package name is not allowed")
        cleaned.append(str(package))
    if not cleaned:
        raise ValueError("package name is not allowed")
    return ["apt-get", "install", "-y"] + cleaned


def ensure_package(binary, packages):
    """Download and install a program when the firewall does not have it yet."""
    ok, _, _ = run(["which", binary])
    if ok:
        return True, ""
    run(["apt-get", "update"], timeout=120)
    ok, _, err = run(package_install_argv(packages), timeout=240)
    if not ok:
        return False, err or "Could not install %s" % packages
    if binary == "suricata":
        run(["systemctl", "disable", "--now", "suricata"], timeout=30)
    ok, _, _ = run(["which", binary])
    if not ok:
        return False, "%s was installed but %s is still missing" % (packages, binary)
    return True, ""


def active_rule_files():
    from core.commercial import rule_file_list
    from db import database
    names = rule_file_list(
        signatures=database.get_setting("traffic_signatures_enabled", "0") == "1",
        appid=database.get_setting("traffic_appid_enabled", "0") == "1",
        https_categories=database.get_setting("traffic_https_categories_enabled", "0") == "1",
        protocols=database.get_setting("traffic_protoid_enabled", "0") == "1",
    )
    return [
        name for name in names
        if name == "fguard-apps.rules" or os.path.isfile(os.path.join(RULES_DIR, name))
    ]


def apply_ips(enabled, cidrs, interfaces, wan_iface, lan_ifaces):
    """Install or remove the fail-open Suricata path. Traffic continues if Suricata is down."""
    if not IS_LINUX or not is_root():
        return False, "Traffic IPS requires Linux root"
    if not enabled:
        _drop_ips_chain()
        run(["systemctl", "stop", "fguard-suricata"])
        return True, "Traffic IPS stopped"
    ok, err = ensure_package("suricata", "suricata")
    if not ok:
        return False, err
    os.makedirs(RULES_DIR, exist_ok=True)
    os.makedirs(os.path.dirname(EVE_PATH), exist_ok=True)
    store_files = False
    try:
        from db import database
        store_files = database.get_setting("traffic_av_enabled", "0") == "1"
    except Exception:
        store_files = False
    with open(SURICATA_YAML, "w", encoding="utf-8") as handle:
        handle.write(render_suricata_yaml(
            cidrs, interfaces, file_store=store_files, rule_files=active_rule_files(),
        ))
    if not os.path.isfile(APP_RULES):
        with open(APP_RULES, "w", encoding="utf-8") as handle:
            handle.write(render_app_rules([]))
    # Never fight the stock distro unit — FGUARD owns NFQUEUE via fguard-suricata.
    run(["systemctl", "disable", "--now", "suricata"], timeout=30)
    unit = (
        "[Unit]\nDescription=FGUARD Suricata\nAfter=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\nType=simple\n"
        "ExecStart=/usr/bin/suricata -c %s -q %d --pidfile /run/fguard-suricata.pid\n"
        "Restart=on-failure\nRestartSec=3\n"
        "[Install]\nWantedBy=multi-user.target\n"
        % (SURICATA_YAML, QUEUE_NUM)
    )
    os.makedirs("/etc/systemd/system", exist_ok=True)
    with open("/etc/systemd/system/fguard-suricata.service", "w", encoding="utf-8") as handle:
        handle.write(unit)
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "enable", "fguard-suricata"], timeout=20)
    ok, _, err = run(["systemctl", "restart", "fguard-suricata"], timeout=45)
    if not ok:
        return False, err or "suricata did not start"
    # Confirm the daemon actually stayed up (restart can race with rule load).
    import time as _time
    _time.sleep(2)
    ok_a, out_a, _ = run(["systemctl", "is-active", "fguard-suricata"], timeout=10)
    if not ok_a or (out_a or "").strip() != "active":
        return False, err or "suricata failed after restart"
    from core.parity import custom_ifaces, custom_scope_enabled
    _drop_ips_chain()
    if custom_scope_enabled():
        _install_ips_chain(custom_ifaces(), "")
    else:
        _install_ips_chain(lan_ifaces, wan_iface)
    start_eve_reader()
    return True, "Traffic IPS started with fail-open"


def apply_app_rules(apps):
    if not IS_LINUX or not is_root():
        return False, "Application rules require Linux root"
    os.makedirs(RULES_DIR, exist_ok=True)
    with open(APP_RULES, "w", encoding="utf-8") as handle:
        handle.write(render_app_rules(apps))
    run(["systemctl", "reload", "fguard-suricata"])
    return True, "Application rules written"


def tls_certificate_blocks():
    """True when a blocked site should show the firewall certificate instead of a dead DNS name."""
    try:
        from db import database
        return database.get_setting("tls_inspect_enabled", "0") == "1"
    except Exception:
        return False


def write_block_names(names):
    """Names whose HTTPS connection is shown the firewall certificate."""
    cleaned = []
    seen = set()
    for name in names or []:
        item = str(name or "").strip().lower().rstrip(".")
        if not item or item in seen or item.startswith("#"):
            continue
        seen.add(item)
        cleaned.append(item)
    try:
        os.makedirs(os.path.dirname(BLOCK_NAMES), exist_ok=True)
        with open(BLOCK_NAMES, "w", encoding="utf-8") as handle:
            handle.write("# Blocked names show the firewall certificate.\n")
            for item in cleaned:
                handle.write(item + "\n")
    except OSError:
        return False
    return True


def collect_block_names(extra=None):
    """Category feed plus web blocker blocks, minus names left open."""
    names = []
    seen = set()
    for name in list(extra or []):
        item = str(name or "").strip().lower().rstrip(".")
        if item and item not in seen:
            seen.add(item)
            names.append(item)
    if os.path.isfile(CATEGORY_DOMAINS):
        try:
            with open(CATEGORY_DOMAINS, encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    item = line.strip().lower().rstrip(".")
                    if item and item not in seen:
                        seen.add(item)
                        names.append(item)
        except OSError:
            pass
    opened = set()
    try:
        from core.web_filter import _get_blocked_domains, open_domains
        opened = open_domains()
        for item in _get_blocked_domains():
            item = str(item or "").strip().lower().rstrip(".")
            if item and item not in seen:
                seen.add(item)
                names.append(item)
    except Exception:
        opened = set()
    try:
        from db import database
        for rule in database.get_proxy_rules():
            if not rule.get("enabled") or (rule.get("action") or "").upper() != "BLOCK":
                continue
            item = str(rule.get("pattern") or "").strip().lower().lstrip(".").rstrip(".")
            if item and " " not in item and "/" not in item and "." in item and item not in seen:
                seen.add(item)
                names.append(item)
    except Exception:
        pass
    return [item for item in names if not domain_left_open(item, opened)]


def _clear_category_dns():
    os.makedirs(os.path.dirname(CATEGORY_DNS), exist_ok=True)
    with open(CATEGORY_DNS, "w", encoding="utf-8") as handle:
        handle.write("# FGUARD category feed. Shown through the firewall certificate.\n")


def lan_answer_addresses(lan_value):
    """IPv4 addresses of the inspected LAN. Blocked names are answered with the first one."""
    found = []
    if not IS_LINUX:
        return found
    for iface in lan_ifaces(lan_value):
        ok, out, _ = run(["ip", "-4", "addr", "show", "dev", iface])
        if not ok:
            continue
        ip = parse_iface_ipv4(out or "")
        if ip and ip not in found:
            found.append(ip)
    return found


def web_answer_names():
    """The web blocker's own names. Small enough to answer from the firewall."""
    names = []
    seen = set()
    opened = set()
    try:
        from core.web_filter import _get_blocked_domains, open_domains
        opened = open_domains()
        for item in _get_blocked_domains():
            item = str(item or "").strip().lower().rstrip(".")
            if item and item not in seen:
                seen.add(item)
                names.append(item)
    except Exception:
        opened = set()
    try:
        from db import database
        for rule in database.get_proxy_rules():
            if not rule.get("enabled") or (rule.get("action") or "").upper() != "BLOCK":
                continue
            item = str(rule.get("pattern") or "").strip().lower().lstrip(".").rstrip(".")
            if item and " " not in item and "/" not in item and "." in item and item not in seen:
                seen.add(item)
                names.append(item)
    except Exception:
        pass
    return [item for item in names if not domain_left_open(item, opened)]


def apply_certificate_nat(lan_iface, addresses, guest_nets, port=8443):
    """Redirect HTTPS that DNS sent to the firewall. Guest DNS keeps the real address."""
    if not IS_LINUX or not is_root():
        return False
    _drop_comment_rules("nat", "fguard_tls_cert")
    _drop_comment_rules("nat", "fguard_tls_guest_dns")
    for rule in reversed(own_redirect_rules(lan_iface, addresses, port)):
        run(["iptables", "-t", "nat", "-I", "PREROUTING", "1"] + rule)
    for rule in reversed(guest_dns_rules(guest_nets)):
        run(["iptables", "-t", "nat", "-I", "PREROUTING", "1"] + rule)
    return True


def apply_categories(domains):
    if not IS_LINUX or not is_root():
        return False, "Category DNS requires Linux root"
    os.makedirs(os.path.dirname(CATEGORY_DNS), exist_ok=True)
    try:
        os.makedirs(RULES_DIR, exist_ok=True)
        with open(CATEGORY_DOMAINS, "w", encoding="utf-8") as handle:
            handle.write("\n".join(domains) + ("\n" if domains else ""))
    except OSError:
        pass
    if tls_certificate_blocks():
        _clear_category_dns()
        use_certificate_for_blocks()
    else:
        with open(CATEGORY_DNS, "w", encoding="utf-8") as handle:
            handle.write(dnsmasq_lines(domains))
        write_block_names([])
        try:
            if os.path.isfile(CERT_DNS):
                os.remove(CERT_DNS)
        except OSError:
            pass
    ok, _, err = run(["systemctl", "restart", "dnsmasq"], timeout=20)
    if not ok:
        return False, err or "dnsmasq did not restart"
    return True, "%d domains installed" % len(domains)


def use_certificate_for_blocks():
    """Let inspected names resolve, and remember which names the web filter cut."""
    if not IS_LINUX or not is_root():
        return False
    from db import database
    names = collect_block_names()
    write_block_names(names)
    lan = database.get_setting("lan_interface", "") or ""
    try:
        os.makedirs(os.path.dirname(OUR_ADDRESSES), exist_ok=True)
        with open(OUR_ADDRESSES, "w", encoding="utf-8") as handle:
            handle.write("# Public HTTPS is inspected on the path. Names are not sent here.\n")
    except OSError:
        pass
    os.makedirs(os.path.dirname(CERT_DNS), exist_ok=True)
    with open(CERT_DNS, "w", encoding="utf-8") as handle:
        handle.write("# Inspected names resolve normally. The firewall replaces the certificate on the way.\n")
    _clear_category_dns()
    try:
        from core.web_filter import DNSMASQ_FILTER, _write_hosts_filter
        os.makedirs(os.path.dirname(DNSMASQ_FILTER), exist_ok=True)
        with open(DNSMASQ_FILTER, "w", encoding="utf-8") as handle:
            handle.write("# FGUARD web filter. Blocked HTTPS shows the firewall certificate.\n")
        # /etc/hosts overrides dnsmasq. A 0.0.0.0 line there never starts TLS.
        _write_hosts_filter([])
    except Exception:
        pass
    try:
        vlans = database.get_vlans()
    except Exception:
        vlans = []
    apply_certificate_nat(lan, [], guest_networks(vlans))
    run(["systemctl", "restart", "dnsmasq"], timeout=60)
    return True


def restore_dns_blocks():
    """Put the DNS blocks back when HTTPS inspection is turned off."""
    if not IS_LINUX or not is_root():
        return False
    domains = []
    if os.path.isfile(CATEGORY_DOMAINS):
        try:
            with open(CATEGORY_DOMAINS, encoding="utf-8", errors="ignore") as handle:
                domains = [line.strip() for line in handle if line.strip()]
        except OSError:
            domains = []
    os.makedirs(os.path.dirname(CATEGORY_DNS), exist_ok=True)
    with open(CATEGORY_DNS, "w", encoding="utf-8") as handle:
        handle.write(dnsmasq_lines(domains))
    write_block_names([])
    try:
        if os.path.isfile(CERT_DNS):
            os.remove(CERT_DNS)
    except OSError:
        pass
    try:
        with open(OUR_ADDRESSES, "w", encoding="utf-8") as handle:
            handle.write("")
    except OSError:
        pass
    _drop_comment_rules("nat", "fguard_tls_cert")
    _drop_comment_rules("nat", "fguard_tls_guest_dns")
    try:
        from core.web_filter import _get_blocked_domains, _write_dnsmasq_filter, _write_hosts_filter
        blocked = _get_blocked_domains()
        _write_dnsmasq_filter(blocked)
        _write_hosts_filter(blocked)
    except Exception:
        pass
    run(["systemctl", "restart", "dnsmasq"], timeout=20)
    return True


def remove_categories():
    if os.path.isfile(CATEGORY_DNS):
        try:
            os.remove(CATEGORY_DNS)
        except OSError as exc:
            return False, str(exc)
    if IS_LINUX and is_root():
        run(["systemctl", "restart", "dnsmasq"], timeout=20)
    return True, "Category DNS removed"


def measure_interfaces(seconds=1):
    path = "/proc/net/dev"
    try:
        with open(path, "r", encoding="utf-8") as handle:
            before = parse_proc_net_dev(handle.read())
    except OSError as exc:
        return False, str(exc)
    time.sleep(max(0.2, float(seconds)))
    with open(path, "r", encoding="utf-8") as handle:
        after = parse_proc_net_dev(handle.read())
    return True, interface_rates(before, after, seconds)


def start_eve_reader():
    global _reader_started
    if _reader_started:
        return
    _reader_started = True
    import threading
    threading.Thread(target=_eve_loop, daemon=True).start()


def _eve_loop():
    offset = 0
    while True:
        try:
            if os.path.isfile(EVE_PATH):
                with open(EVE_PATH, "r", encoding="utf-8", errors="ignore") as handle:
                    handle.seek(offset)
                    for line in handle:
                        record_eve_line(line)
                    offset = handle.tell()
        except Exception:
            pass
        try:
            from db import database
            if database.get_setting("traffic_av_decrypt_enabled", "0") == "1":
                _scan_decrypted_files()
        except Exception:
            pass
        time.sleep(2)


def _drop_ip6_comment(comment, table="filter", limit=64):
    for _ in range(limit):
        command = ["ip6tables"]
        if table != "filter":
            command += ["-t", table]
        ok, out, _ = run(command + ["-S"])
        if not ok:
            return
        line = ""
        for item in (out or "").splitlines():
            if comment in item and item.startswith("-A "):
                line = item
                break
        if not line:
            return
        parts = line.split()
        delete = ["ip6tables"]
        if table != "filter":
            delete += ["-t", table]
        run(delete + ["-D", parts[1]] + parts[2:])


def apply_tls_guest(lan_iface, networks):
    """Guest sources keep the real certificate and are not forced off HTTP/3."""
    if not IS_LINUX or not is_root():
        return False, "HTTPS inspection requires Linux root"
    _drop_comment_rules("nat", "fguard_tls_guest")
    _drop_comment_rules("filter", "fguard_tls_guest")
    _drop_comment_rules("raw", "fguard_tls_guest")
    rules = guest_bypass_rules(lan_iface, networks)
    for rule in reversed(rules):
        proto = rule[rule.index("-p") + 1]
        if proto == "tcp":
            run(["iptables", "-t", "nat", "-I", "PREROUTING", "1"] + rule)
        else:
            run(["iptables", "-I", "FORWARD", "1"] + rule[:-1] + ["ACCEPT"])
        run(["iptables", "-t", "raw", "-I", "PREROUTING", "1"] + rule)
    return True, "Guest networks keep their own certificate"


def apply_tls_nft(guest_nets, exclude):
    """Install the same catch with nft when the command exists. Missing nft is not a failure."""
    if not IS_LINUX or not is_root():
        return False, "HTTPS inspection requires Linux root"
    path = "/etc/fguard/tls-nft.nft"
    try:
        os.makedirs("/etc/fguard", exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(tls_nft_script(guest_nets, exclude))
    except OSError as exc:
        return False, str(exc)
    run(["nft", "delete", "table", "inet", "fguard_tls"])
    ok, _, err = run(["nft", "-f", path], timeout=20)
    return ok, err or ""


def apply_tls_raw(lan_iface):
    """Drop HTTP/3 and IPv6 web before conntrack can keep an old bypass alive."""
    if not IS_LINUX or not is_root():
        return False, "HTTPS inspection requires Linux root"
    _drop_comment_rules("raw", "fguard_tls_raw")
    _drop_ip6_comment("fguard_tls_raw", table="raw")
    rules_v4, rules_v6 = tls_raw_rules(lan_iface)
    extra_v4, extra_v6 = tls_global_raw_rules()
    for rule in reversed(rules_v4 + extra_v4):
        run(["iptables", "-t", "raw", "-I", "PREROUTING", "1"] + rule)
    ipv6_dropped = False
    for rule in reversed(rules_v6 + extra_v6):
        ok, _, _ = run(["ip6tables", "-t", "raw", "-I", "PREROUTING", "1"] + rule)
        if ok and rule[-1] == "DROP":
            ipv6_dropped = True
    if not ipv6_dropped:
        _hold_ipv6_web()
    return True, "HTTP/3 cannot skip inspection"


def _hold_ipv6_web():
    """Last resort when ip6tables cannot drop IPv6 web. Clients then use inspected IPv4."""
    ok, out, _ = run(["sysctl", "-n", "net.ipv6.conf.all.forwarding"])
    if ok and (out or "").strip() == "1":
        try:
            os.makedirs("/etc/fguard", exist_ok=True)
            with open("/etc/fguard/ipv6-forwarding-was-on", "w", encoding="ascii") as handle:
                handle.write("1\n")
        except OSError:
            pass
    run(["sysctl", "-w", "net.ipv6.conf.all.forwarding=0"])


def _release_ipv6_web():
    path = "/etc/fguard/ipv6-forwarding-was-on"
    if not os.path.isfile(path):
        return
    run(["sysctl", "-w", "net.ipv6.conf.all.forwarding=1"])
    try:
        os.remove(path)
    except OSError:
        pass


def apply_tls_ipv6(lan_iface):
    """Force this LAN's IPv6 web traffic onto the IPv4 inspection path."""
    if not IS_LINUX or not is_root():
        return False, "HTTPS inspection requires Linux root"
    _drop_ip6_comment("fguard_tls_ipv6")
    for rule in reversed(tls_ipv6_rules(lan_iface)):
        run(["ip6tables", "-I", "FORWARD", "1"] + rule)
    return True, "IPv6 web traffic on this LAN uses IPv4"


def _drop_comment_rules(table, comment, limit=128):
    for _ in range(limit):
        rules = _comment_rules(table, comment)
        if not rules:
            return
        chain, args = rules[0]
        if table == "filter":
            run(["iptables", "-D", chain] + args)
        else:
            run(["iptables", "-t", table, "-D", chain] + args)


def apply_tls_private(lan_iface):
    """Skip inspection for private destinations. Called while inspection is on."""
    if not IS_LINUX or not is_root():
        return False, "HTTPS inspection requires Linux root"
    _drop_comment_rules("nat", "fguard_tls_private")
    _drop_comment_rules("filter", "fguard_quic_private")
    nat_rules, filter_rules = tls_private_rules(lan_iface)
    for rule in nat_rules:
        run(["iptables", "-t", "nat", "-I", "PREROUTING", "1"] + rule)
    for rule in filter_rules:
        run(["iptables", "-I", "FORWARD", "1"] + rule)
    return True, "Private networks stay on their own certificate"


def apply_tls_exclusions(lan_iface, addresses):
    """Replace the device exceptions while HTTPS inspection is on."""
    if not IS_LINUX or not is_root():
        return False, "HTTPS inspection requires Linux root"
    _drop_comment_rules("nat", "fguard_tls_exclude")
    _drop_comment_rules("filter", "fguard_tls_exclude")
    nat_rules, filter_rules = tls_exclude_rules(lan_iface, addresses)
    for rule in nat_rules:
        run(["iptables", "-t", "nat", "-I", "PREROUTING", "1"] + rule)
    for rule in filter_rules:
        run(["iptables", "-I", "FORWARD", "1"] + rule)
    return True, "Excluded %d devices" % len(nat_rules)


def _comment_rules(table, comment):
    ok, out, _ = run(["iptables", "-t", table, "-S"])
    if not ok:
        return []
    found = []
    for line in (out or "").splitlines():
        if comment in line and line.startswith("-A "):
            chain = line.split()[1]
            found.append((chain, line.split()[2:]))
    return found


def enable_tls(confirmed, lan_iface):
    plan = tls_plan(True, confirmed)
    if not IS_LINUX or not is_root():
        return False, "HTTPS inspection requires Linux root"
    from db import database
    try:
        vlans = database.get_vlans()
    except Exception:
        vlans = []
    ifaces = inspection_ifaces(lan_iface, vlans)
    if not ifaces:
        return False, "Set the LAN interface first"
    plan["scan_downloads"] = True
    if database.get_setting("traffic_av_decrypt_enabled", "0") == "1":
        os.makedirs(TLS_CONTENT, exist_ok=True)
        plan["content_log"] = TLS_CONTENT
    os.makedirs(TLS_DIR, exist_ok=True)
    ok, err = ensure_inspection_ca(plan["ca_key"], plan["ca_cert"])
    if not ok:
        return False, err
    _drop_comment_rules("nat", "fguard_tls_bypass")
    _drop_comment_rules("nat", "fguard_tls_inspect")
    for iface in ifaces:
        redirect = [
            "-i", iface, "-p", "tcp", "--dport", "443",
            "-m", "comment", "--comment", "fguard_tls_inspect",
            "-j", "REDIRECT", "--to-ports", str(plan["listen_port"]),
        ]
        run(["iptables", "-t", "nat", "-A", "PREROUTING"] + redirect)
    for rule in tls_source_redirect_rules(plan["listen_port"]):
        run(["iptables", "-t", "nat", "-A", "PREROUTING"] + rule)
    run([
        "iptables", "-I", "INPUT", "1", "-p", "tcp", "--dport", str(plan["listen_port"]),
        "-m", "comment", "--comment", "fguard_tls_inspect", "-j", "ACCEPT",
    ])
    from core.commercial import quic_rules
    for rule in quic_rules(ifaces):
        check, _, _ = run(["iptables", "-C", "FORWARD"] + rule)
        if not check:
            run(["iptables", "-I", "FORWARD", "1"] + rule)
    saved = database.get_setting("tls_inspect_exclude", "") or ""
    excluded = parse_tls_exclusions(saved)
    guests = guest_networks(vlans)
    apply_tls_exclusions(ifaces, excluded)
    apply_tls_private(ifaces)
    apply_tls_ipv6(ifaces)
    apply_tls_raw(ifaces)
    apply_tls_nft(guests, excluded)
    apply_tls_guest(ifaces, guests)
    use_certificate_for_blocks()
    command, root = inspection_command(plan)
    unit = (
        "[Unit]\nDescription=FGUARD HTTPS inspection\n\n"
        "[Service]\nWorkingDirectory=%s\nExecStart=%s\nRestart=on-failure\n\n"
        "[Install]\nWantedBy=multi-user.target\n" % (root, " ".join(command))
    )
    with open("/etc/systemd/system/fguard-tls.service", "w", encoding="utf-8") as handle:
        handle.write(unit)
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "enable", "fguard-tls"])
    ok, _, err = run(["systemctl", "restart", "fguard-tls"], timeout=20)
    if not ok:
        return False, err or "HTTPS inspection did not start"
    return True, "HTTPS inspection started for internet traffic. Install the CA on every client."


def disable_tls():
    if IS_LINUX and is_root():
        for comment in ("fguard_tls_bypass", "fguard_tls_inspect", "fguard_tls_exclude", "fguard_tls_private"):
            _drop_comment_rules("nat", comment)
        _drop_comment_rules("filter", "fguard_tls_inspect")
        _drop_comment_rules("filter", "fguard_quic")
        _release_ipv6_web()
        _drop_comment_rules("filter", "fguard_tls_exclude")
        _drop_comment_rules("filter", "fguard_quic_private")
        _drop_ip6_comment("fguard_tls_ipv6")
        _drop_comment_rules("raw", "fguard_tls_raw")
        _drop_ip6_comment("fguard_tls_raw", table="raw")
        run(["nft", "delete", "table", "inet", "fguard_tls"])
        _drop_comment_rules("nat", "fguard_tls_guest")
        _drop_comment_rules("filter", "fguard_tls_guest")
        _drop_comment_rules("raw", "fguard_tls_guest")
        run(["systemctl", "disable", "--now", "fguard-tls"])
        restore_dns_blocks()
    return True, "HTTPS inspection stopped"


def _scan_decrypted_files():
    from core import gateway_av
    from db import database
    folder = os.path.realpath(TLS_CONTENT)
    if not os.path.isdir(folder):
        return
    for name in os.listdir(folder)[:40]:
        path = os.path.realpath(os.path.join(folder, name))
        if not path.startswith(folder + os.sep) or not os.path.isfile(path):
            continue
        if os.path.getsize(path) > 20 * 1024 * 1024:
            continue
        clean, threat = gateway_av.scan_file(path)
        if not clean:
            database.add_log(
                "BLOCK", rule_name="ClamAV",
                details="Decrypted download blocked: %s" % (threat or name),
            )


def signature_action():
    """Drop a serious rule. An explicit alert or drop choice covers every rule."""
    from core.parity import signature_mode_enabled
    from db import database
    chosen = (database.get_setting("traffic_sig_mode", "") or "").strip().lower()
    if signature_mode_enabled() and chosen in ("drop", "alert"):
        return chosen
    return "serious"


def install_signatures(blob):
    from core.commercial import extract_rules_from_tar
    from core.parity import rewrite_signatures
    from db import database
    text = extract_rules_from_tar(blob)
    disabled = [row["sid"] for row in database.list_signature_overrides() if row["mode"] == "disable"]
    text = rewrite_signatures(text, signature_action(), disabled)
    os.makedirs(RULES_DIR, exist_ok=True)
    with open(SIGNATURE_RULES, "w", encoding="utf-8") as handle:
        handle.write(text)
    return text.count("\n")


def download_signatures():
    request = urllib.request.Request(SIGNATURE_URL, headers={"User-Agent": "FGUARD"})
    with urllib.request.urlopen(request, timeout=60) as response:
        blob = response.read(40 * 1024 * 1024 + 1)
    if len(blob) > 40 * 1024 * 1024:
        blob = blob[:40 * 1024 * 1024]
    return install_signatures(blob)


def _web_blocker_view():
    """Which category feeds are on, and which names the web blocker left open."""
    enabled = {}
    opened = set()
    try:
        from db import database
        enabled = {row["name"]: bool(row["enabled"]) for row in database.get_web_categories()}
    except Exception:
        enabled = {}
    try:
        from core.web_filter import open_domains
        opened = open_domains()
    except Exception:
        opened = set()
    return enabled, opened


def update_category_feeds():
    domains = []
    errors = []
    seen = set()
    from core.parity import feed_cap, lists_extended
    extended = lists_extended()
    cap = feed_cap(extended)
    enabled, opened = _web_blocker_view()
    for name, url in CATEGORY_FEEDS.items():
        if not feed_kept(name, enabled):
            continue
        try:
            for domain in parse_domain_list(fetch_feed(url), limit=cap):
                if not category_domain_safe(domain) or domain in seen or domain_left_open(domain, opened):
                    continue
                seen.add(domain)
                domains.append(domain)
                if extended and len(domains) >= cap:
                    break
        except Exception as exc:
            errors.append("%s: %s" % (name, exc))
        if extended and len(domains) >= cap:
            break
    return domains, errors


def refresh_web_blocker_policy():
    """Rebuild the category list after the web blocker changes. Empty means the chosen categories are off."""
    from db import database
    if database.get_setting("traffic_categories_enabled", "0") != "1":
        return False
    domains, errors = update_category_feeds()
    if not domains and errors:
        return False
    ok, _msg = apply_categories(domains)
    return bool(ok)


IPSET_FILE = "/etc/fguard/block-ips.ipset"
IP_FEEDS = (
    ("Spamhaus DROP", "https://www.spamhaus.org/drop/drop.txt"),
    ("Spamhaus EDROP", "https://www.spamhaus.org/drop/edrop.txt"),
)
PROTO_RULES = os.path.join(RULES_DIR, "fguard-proto.rules")


def update_ip_feeds():
    from core.parity import parse_ip_network_list
    networks = []
    seen = set()
    errors = []
    for name, url in IP_FEEDS:
        try:
            for network in parse_ip_network_list(fetch_feed(url)):
                if network not in seen:
                    seen.add(network)
                    networks.append(network)
        except Exception as exc:
            errors.append("%s: %s" % (name, exc))
    return networks, errors


def apply_ip_blocklist(networks):
    if not IS_LINUX or not is_root():
        return False, "IP lists require Linux root"
    from core.parity import ipset_restore_lines
    os.makedirs("/etc/fguard", exist_ok=True)
    with open(IPSET_FILE, "w", encoding="utf-8") as handle:
        handle.write(ipset_restore_lines(networks))
    return load_ipset_file(IPSET_FILE, len(networks))


def load_ipset_file(path, count=None):
    """Load a saved ipset and put the drop rule back. Used after reboot."""
    if not IS_LINUX or not is_root():
        return False, "IP lists require Linux root"
    if not os.path.isfile(path):
        return False, "No saved IP list"
    ok, _, err = run(["ipset", "restore", "-exist", "-file", path], timeout=60)
    if not ok:
        return False, err or "ipset restore failed"
    _install_block_chain()
    if count is None:
        return True, "IP list restored from disk"
    return True, "%d networks installed" % count


def restore_saved_ipset():
    """Bring the Spamhaus list back immediately. Download only when the file is missing."""
    if os.path.isfile(IPSET_FILE):
        return load_ipset_file(IPSET_FILE)
    networks, errors = update_ip_feeds()
    if not networks:
        return False, "; ".join(errors) or "No IP list downloaded"
    return apply_ip_blocklist(networks)


def _install_block_chain():
    """Drop listed addresses, but never local traffic, mail, printers, or RDP."""
    run(["iptables", "-N", "FGUARD_BLOCK"])
    run(["iptables", "-F", "FGUARD_BLOCK"])
    for net in PRIVATE_NETS:
        run(["iptables", "-A", "FGUARD_BLOCK", "-d", net, "-j", "RETURN"])
    for rule in office_port_rules():
        run(["iptables", "-A", "FGUARD_BLOCK"] + rule)
    run([
        "iptables", "-A", "FGUARD_BLOCK",
        "-m", "set", "--match-set", "fguard_block_ips", "dst", "-j", "DROP",
    ])
    for _ in range(8):
        rules = _comment_rules("filter", "fguard_block_ips")
        if not rules:
            break
        chain, args = rules[0]
        run(["iptables", "-D", chain] + args)
    run([
        "iptables", "-I", "FORWARD", "1",
        "-m", "comment", "--comment", "fguard_block_ips", "-j", "FGUARD_BLOCK",
    ])


def remove_ip_blocklist():
    if IS_LINUX and is_root():
        for _ in range(8):
            rules = _comment_rules("filter", "fguard_block_ips")
            if not rules:
                break
            chain, args = rules[0]
            run(["iptables", "-D", chain] + args)
        run(["iptables", "-F", "FGUARD_BLOCK"])
        run(["iptables", "-X", "FGUARD_BLOCK"])
        run(["ipset", "destroy", "fguard_block_ips"])
    return True, "IP block list removed"


def write_proto_rules():
    from core.parity import render_proto_rules
    os.makedirs(RULES_DIR, exist_ok=True)
    with open(PROTO_RULES, "w", encoding="utf-8") as handle:
        handle.write(render_proto_rules())


def record_samples():
    from db import database
    ok, rates = measure_interfaces(1)
    if not ok or not isinstance(rates, dict):
        return
    for iface, row in rates.items():
        if iface == "lo":
            continue
        database.add_traffic_sample(iface, row.get("rx_mbps") or 0, row.get("tx_mbps") or 0)


def start_optional_jobs():
    """Hourly signature and list refresh, and five-minute graphs. Both no-op while their switches are off."""
    global _jobs_started
    if _jobs_started:
        return
    _jobs_started = True
    import threading
    threading.Thread(target=_optional_loop, daemon=True).start()


_jobs_started = False


def _optional_loop():
    tick = 0
    while True:
        time.sleep(300)
        tick += 1
        try:
            from db import database
            if database.get_setting("traffic_stats_enabled", "0") == "1":
                record_samples()
            if tick % 12 != 0:
                continue
            if (database.get_setting("traffic_sig_autoupdate", "0") == "1"
                    and database.get_setting("traffic_signatures_enabled", "0") == "1"):
                download_signatures()
                if database.get_setting("traffic_ips_enabled", "0") == "1":
                    wan = database.get_setting("wan_interface", "") or ""
                    lan = database.get_setting("lan_interface", "") or ""
                    lans = [item.strip() for item in lan.split(",") if item.strip()]
                    apply_ips(True, [], lans + ([wan] if wan else []), wan, lans)
            if (database.get_setting("traffic_lists_autoupdate", "0") == "1"
                    and database.get_setting("traffic_categories_enabled", "0") == "1"):
                domains, _errors = update_category_feeds()
                if domains:
                    apply_categories(domains)
                    database.set_setting("traffic_lists_domains", str(len(domains)))
                    database.set_setting("traffic_lists_updated", datetime.now().isoformat())
            if (database.get_setting("traffic_lists_extended", "0") == "1"
                    and database.get_setting("traffic_lists_autoupdate", "0") == "1"):
                networks, _errors = update_ip_feeds()
                if networks:
                    apply_ip_blocklist(networks)
                    database.set_setting("traffic_lists_ips", str(len(networks)))
        except Exception:
            pass


def relax_installed_signatures():
    """Apply the chosen signature action. Serious rules drop unless alert was chosen."""
    from core.parity import rewrite_signatures
    from db import database
    action = signature_action()
    if action == "drop" or not os.path.isfile(SIGNATURE_RULES):
        return False
    with open(SIGNATURE_RULES, encoding="utf-8", errors="ignore") as handle:
        text = handle.read()
    try:
        disabled = [row["sid"] for row in database.list_signature_overrides() if row["mode"] == "disable"]
    except Exception:
        disabled = []
    rewritten = rewrite_signatures(text, action, disabled)
    if rewritten == text:
        return False
    with open(SIGNATURE_RULES, "w", encoding="utf-8") as handle:
        handle.write(rewritten)
    if IS_LINUX and is_root():
        run(["systemctl", "reload", "fguard-suricata"], timeout=20)
    return True


def filter_saved_categories():
    """Rewrite the installed category file so protected names resolve again."""
    from db import database
    if database.get_setting("traffic_categories_enabled", "0") != "1":
        return False
    if not os.path.isfile(CATEGORY_DOMAINS):
        return False
    domains = []
    seen = set()
    had = False
    _enabled, opened = _web_blocker_view()
    with open(CATEGORY_DOMAINS, encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            domain = line.strip()
            if not domain:
                continue
            had = True
            if not category_domain_safe(domain) or domain in seen or domain_left_open(domain, opened):
                continue
            seen.add(domain)
            domains.append(domain)
    if not had:
        return False
    ok, _msg = apply_categories(domains)
    return bool(ok)


def restore():
    """After boot, bring back inspection that an administrator already turned on."""
    from db import database
    from core.parity import boot_restore_plan
    plan = boot_restore_plan(database.get_all_settings())
    done = []
    if plan["ips"]:
        wan = database.get_setting("wan_interface", "") or ""
        lan = database.get_setting("lan_interface", "") or ""
        lans = [item.strip() for item in lan.split(",") if item.strip()]
        ifaces = list(lans)
        if wan and wan not in ifaces:
            ifaces.append(wan)
        ok, _msg = apply_ips(True, [], ifaces, wan, lans)
        done.append("ips" if ok else "ips-failed")
    if plan["tls"]:
        lan = database.get_setting("lan_interface", "") or ""
        try:
            ok, _msg = enable_tls(True, lan)
        except ValueError:
            ok = False
        done.append("tls" if ok else "tls-failed")
    if plan["ipset"]:
        ok, _msg = restore_saved_ipset()
        done.append("ipset" if ok else "ipset-failed")
    if relax_installed_signatures():
        done.append("signatures")
    if refresh_web_blocker_policy() or filter_saved_categories():
        done.append("categories")
    if not done:
        return False, "Traffic inspection is off"
    return True, " ".join(done)


def status():
    from db import database
    suricata = False
    if IS_LINUX:
        ok, out, _ = run(["systemctl", "is-active", "fguard-suricata"])
        suricata = ok and out == "active"
    return {
        "ips_enabled": database.get_setting("traffic_ips_enabled", "0") == "1",
        "suricata_active": suricata,
        "categories_enabled": database.get_setting("traffic_categories_enabled", "0") == "1",
        "av_enabled": database.get_setting("traffic_av_enabled", "0") == "1",
        "tls_enabled": database.get_setting("tls_inspect_enabled", "0") == "1",
        "tls_exclude": database.get_setting("tls_inspect_exclude", "") or "",
        "ips_exempt_tcp": database.get_setting("ips_exempt_tcp", "") or "",
        "signatures_enabled": database.get_setting("traffic_signatures_enabled", "0") == "1",
        "appid_enabled": database.get_setting("traffic_appid_enabled", "0") == "1",
        "https_categories_enabled": database.get_setting("traffic_https_categories_enabled", "0") == "1",
        "av_decrypt_enabled": database.get_setting("traffic_av_decrypt_enabled", "0") == "1",
        "scope_enabled": database.get_setting("traffic_ips_scope_enabled", "0") == "1",
        "ips_ifaces": database.get_setting("traffic_ips_ifaces", "") or "",
        "sig_mode_enabled": database.get_setting("traffic_sig_mode_enabled", "0") == "1",
        "sig_mode": database.get_setting("traffic_sig_mode", "drop") or "drop",
        "sig_autoupdate": database.get_setting("traffic_sig_autoupdate", "0") == "1",
        "lists_extended": database.get_setting("traffic_lists_extended", "0") == "1",
        "lists_autoupdate": database.get_setting("traffic_lists_autoupdate", "0") == "1",
        "lists_domains": database.get_setting("traffic_lists_domains", "0") or "0",
        "lists_ips": database.get_setting("traffic_lists_ips", "0") or "0",
        "lists_updated": database.get_setting("traffic_lists_updated", "") or "",
        "stats_enabled": database.get_setting("traffic_stats_enabled", "0") == "1",
        "protoid_enabled": database.get_setting("traffic_protoid_enabled", "0") == "1",
        "groups_enabled": database.get_setting("rules_groups_enabled", "0") == "1",
        "updated": datetime.now().isoformat(),
    }
