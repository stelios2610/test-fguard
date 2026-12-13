"""Geoblock — network-level country blocking via ipset + iptables.

Reads blocked_countries from DB, builds a whitelist ipset of allowed
country CIDRs, and DROPs WAN traffic from everywhere else in
FGUARD_INPUT (including VPN ports). Private WAN ranges (Cosmote LAN)
are exempt so the firewall stays reachable on 192.168.100.0/24.
"""
import os
import re
import json
import urllib.request
import subprocess
import time
from db import database
from core.platform import IS_LINUX, run

IPSET_NAME   = "geo_allowed"
IPSET_SAVE   = "/etc/ipset.d/geo_allowed.ipset"
CHAIN        = "FGUARD_INPUT"
WAN_IFACE    = None          # auto-detected from DB
COMMENT_TAG  = "aegis_geoblock"

# Site-to-site WG/IKE are peer-locked. SSL VPN 1194 is ACCEPTed on WAN
# so road warriors can reach 192.168.0.254 and 10.16.0.1.

# Country CIDR source: ipdeny.com (free, no key needed)
_CIDR_URL = "https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone"


def _get_wan_iface():
    global WAN_IFACE
    if WAN_IFACE:
        return WAN_IFACE
    # Primary: read from default route (authoritative — always current)
    r = subprocess.run("ip route show default", shell=True, capture_output=True, text=True)
    tokens = r.stdout.split()
    if "dev" in tokens:
        idx = tokens.index("dev")
        if idx + 1 < len(tokens):
            WAN_IFACE = tokens[idx + 1]
            return WAN_IFACE
    # Fallback: DB setting
    try:
        ifaces = database.get_interfaces()
        for i in ifaces:
            if i.get("type") == "WAN" or i.get("role") == "WAN":
                name = i.get("name", "")
                # Only use if interface actually exists
                if name and os.path.exists("/sys/class/net/" + name):
                    WAN_IFACE = name
                    return WAN_IFACE
    except Exception:
        pass
    WAN_IFACE = "ens1"
    return WAN_IFACE


def _get_allowed_countries():
    """Return list of 2-letter country codes that are NOT blocked."""
    raw = database.get_setting("blocked_countries", "[]")
    try:
        blocked = set(json.loads(raw))
    except Exception:
        blocked = set()
    # All ISO 3166-1 alpha-2 codes
    ALL_COUNTRIES = [
        "AF","AX","AL","DZ","AS","AD","AO","AI","AQ","AG","AR","AM","AW","AU","AT","AZ",
        "BS","BH","BD","BB","BY","BE","BZ","BJ","BM","BT","BO","BA","BW","BR","BN","BG",
        "BF","BI","CV","KH","CM","CA","KY","CF","TD","CL","CN","CO","KM","CG","CD","CR",
        "CI","HR","CU","CW","CY","CZ","DK","DJ","DM","DO","EC","EG","SV","GQ","ER","EE",
        "SZ","ET","FK","FO","FJ","FI","FR","GF","PF","GA","GM","GE","DE","GH","GI","GL",
        "GD","GP","GU","GT","GG","GN","GW","GY","HT","HN","HK","HU","IS","IN","ID","IR",
        "IQ","IE","IM","IL","IT","JM","JP","JE","JO","KZ","KE","KI","KP","KR","XK","KW",
        "KG","LA","LV","LB","LS","LR","LY","LI","LT","LU","MO","MG","MW","MY","MV","ML",
        "MT","MH","MQ","MR","MU","YT","MX","FM","MD","MC","MN","ME","MS","MA","MZ","MM",
        "NA","NR","NP","NL","NC","NZ","NI","NE","NG","NU","NF","MK","MP","NO","OM","PK",
        "PW","PS","PA","PG","PY","PE","PH","PN","PL","PT","PR","QA","RE","RO","RU","RW",
        "BL","SH","KN","LC","MF","PM","VC","WS","SM","ST","SA","SN","RS","SC","SL","SG",
        "SX","SK","SI","SB","SO","ZA","SS","ES","LK","SD","SR","SJ","SE","CH","SY","TW",
        "TJ","TZ","TH","TL","TG","TK","TO","TT","TN","TR","TM","TC","TV","UG","UA","AE",
        "GB","US","UY","UZ","VU","VE","VN","VG","VI","WF","EH","YE","ZM","ZW",
        "GR","CY","EU",  # always include GR + a few extras as safety
    ]
    allowed = [cc for cc in ALL_COUNTRIES if cc not in blocked]
    return list(set(allowed))


def _download_cidrs(cc):
    """Download CIDR list for a country code. Returns list of CIDR strings."""
    url = _CIDR_URL.format(cc=cc.lower())
    try:
        req = urllib.request.urlopen(url, timeout=15)
        data = req.read().decode("utf-8", errors="ignore")
        cidrs = [l.strip() for l in data.splitlines() if l.strip() and not l.startswith("#")]
        return cidrs
    except Exception:
        return []


def _ipset_names():
    r = subprocess.run(["ipset", "list", "-n"], capture_output=True, text=True)
    return set((r.stdout or "").split())


def _create_compatible(name):
    """Match the live set's type so ipset swap is accepted."""
    header = []
    typ = "hash:net"
    listed = subprocess.run(["ipset", "list", IPSET_NAME], capture_output=True, text=True)
    if listed.returncode == 0:
        for line in (listed.stdout or "").splitlines():
            if line.startswith("Type:"):
                typ = line.split(":", 1)[1].strip()
            elif line.startswith("Header:"):
                header = line.split(":", 1)[1].split()
                break
    if not header:
        header = ["family", "inet", "hashsize", "1024", "maxelem", "131072"]
    return subprocess.run(
        ["ipset", "create", name, typ, *header],
        capture_output=True, text=True,
    )


def _fill_ipset(name, cidrs):
    payload = "".join("add %s %s\n" % (name, c) for c in cidrs)
    return subprocess.run(
        ["ipset", "restore"], input=payload, capture_output=True, text=True,
    )


def _replace_ipset(cidrs):
    """Load CIDRs into geo_allowed without destroying the set iptables holds."""
    tmp = IPSET_NAME + "_new"
    subprocess.run(["ipset", "destroy", tmp], capture_output=True)
    created = _create_compatible(tmp)
    if created.returncode != 0:
        return False, "ipset create failed: " + (created.stderr or "").strip()

    filled = _fill_ipset(tmp, cidrs)
    if filled.returncode != 0:
        subprocess.run(["ipset", "destroy", tmp], capture_output=True)
        return False, "ipset restore failed: " + (filled.stderr or "").strip()

    if IPSET_NAME in _ipset_names():
        swapped = subprocess.run(
            ["ipset", "swap", tmp, IPSET_NAME], capture_output=True, text=True,
        )
        if swapped.returncode != 0:
            subprocess.run(["ipset", "flush", IPSET_NAME], capture_output=True)
            filled = _fill_ipset(IPSET_NAME, cidrs)
            subprocess.run(["ipset", "destroy", tmp], capture_output=True)
            if filled.returncode != 0:
                return False, "ipset swap failed: " + (swapped.stderr or filled.stderr or "").strip()
        else:
            subprocess.run(["ipset", "destroy", tmp], capture_output=True)
    else:
        renamed = subprocess.run(
            ["ipset", "rename", tmp, IPSET_NAME], capture_output=True, text=True,
        )
        if renamed.returncode != 0:
            return False, "ipset rename failed: " + (renamed.stderr or "").strip()
    return True, ""


def apply_geoblock():
    """Download country CIDRs, build ipset, install iptables rules."""
    if not IS_LINUX:
        return False, "Geoblock requires Linux"
    if not _ensure_ipset_bin():
        return False, "ipset package is missing and could not be installed"

    wan = _get_wan_iface()
    allowed = _get_allowed_countries()

    if not allowed:
        return False, "No allowed countries — would block everything including LAN"

    print("Allowed countries: %s" % allowed)
    print("Downloading country CIDRs...")

    # Collect all CIDRs for allowed countries
    all_cidrs = []
    for cc in allowed:
        cidrs = _download_cidrs(cc)
        if cidrs:
            all_cidrs.extend(cidrs)
            print("  %s: %d ranges" % (cc, len(cidrs)))
        else:
            print("  %s: no data (skipped)" % cc)

    if not all_cidrs:
        return False, "Could not download any country CIDR data"

    # Deduplicate
    all_cidrs = list(set(all_cidrs))
    print("Total CIDRs: %d" % len(all_cidrs))

    # The live set is referenced by iptables, so destroy+create fails with
    # "set with the same name already exists" and the new countries never apply.
    ok, err = _replace_ipset(all_cidrs)
    if not ok:
        return False, err

    count = int(subprocess.run("ipset list %s | grep -c '/' 2>/dev/null" % IPSET_NAME,
                               shell=True, capture_output=True, text=True).stdout.strip() or "0")
    print("ipset populated: %d entries" % count)

    # Save ipset for persistence
    os.makedirs("/etc/ipset.d", exist_ok=True)
    subprocess.run("ipset save %s > %s" % (IPSET_NAME, IPSET_SAVE), shell=True)

    # Rebuild FGUARD_INPUT chain with geoblock
    _apply_chain_rules(wan)

    # Save iptables rules
    subprocess.run("netfilter-persistent save 2>/dev/null || iptables-save > /etc/iptables/rules.v4 2>/dev/null", shell=True)

    # Install ipset restore on boot
    _install_persistence()

    database.set_setting("geoblock_enabled", "1")
    database.add_log("INFO", details="Geoblock applied: %d allowed CIDRs from %s" % (count, str(allowed)))
    return True, "Geoblock active: %d CIDRs, allowed countries: %s" % (count, ", ".join(allowed))


def wan_input_rules(wan, peers, ipset_name, ssl_ports=None, wg_ports=None):
    """FGUARD_INPUT lines, in order.

    An allowed country returns to the policy chain. Default Block All IN
    then drops whatever no earlier rule allows. SSL VPN and WireGuard
    listen ports stay accepted here (WAN VIP inbound). IKE/NAT-T stay
    limited to known peers.
    """
    if ssl_ports is None or wg_ports is None:
        try:
            from core.rules_engine import vpn_inbound_ports
            detected_ssl, detected_wg = vpn_inbound_ports()
        except Exception:
            detected_ssl, detected_wg = [1194], [51820]
        ssl_ports = list(ssl_ports or detected_ssl)
        wg_ports = list(wg_ports or detected_wg)
    rules = [
        "-m state --state ESTABLISHED,RELATED -j ACCEPT",
        "-i lo -j ACCEPT",
        "-i %s -s 10.0.0.0/8 -j RETURN" % wan,
        "-i %s -s 172.16.0.0/12 -j RETURN" % wan,
        "-i %s -s 192.168.0.0/16 -j RETURN" % wan,
        "! -i %s -j RETURN" % wan,
        "-i %s -p tcp -m multiport --dports 22,80,8080,8888 -j DROP" % wan,
    ]
    for port in ssl_ports:
        rules.append("-i %s -p udp --dport %s -j ACCEPT" % (wan, port))
        rules.append("-i %s -p tcp --dport %s -j ACCEPT" % (wan, port))
    for port in wg_ports:
        rules.append("-i %s -p udp --dport %s -j ACCEPT" % (wan, port))
    for peer in peers or []:
        rules.append(
            "-i %s -p udp -m multiport --dports 500,4500 -s %s -j ACCEPT" % (wan, peer)
        )
    if peers:
        rules.append("-i %s -p udp -m multiport --dports 500,4500 -j DROP" % wan)
    rules.append("-i %s -m set --match-set %s src -j RETURN" % (wan, ipset_name))
    rules.append("-i %s -j DROP" % wan)
    return rules


def _apply_chain_rules(wan):
    """Rebuild FGUARD_INPUT with proper geoblock rules."""
    # Flush chain
    subprocess.run("iptables -F %s" % CHAIN, shell=True)

    def ipt(args):
        subprocess.run("iptables -A %s %s" % (CHAIN, args), shell=True)

    for rule in wan_input_rules(wan, _s2s_peer_ips(), IPSET_NAME):
        ipt(rule)

    _ensure_input_jump()
    _apply_ipv6_wan_drop(wan)
    print("FGUARD_INPUT chain rebuilt with geoblock")


_ENDPOINT_RE = re.compile(r"^\s*Endpoint\s*=\s*(\S+)\s*$", re.I)
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def peer_endpoint_hosts(text):
    """Hostnames and addresses from WireGuard Endpoint lines."""
    hosts = []
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        match = _ENDPOINT_RE.match(line)
        if not match:
            continue
        host = match.group(1).rsplit(":", 1)[0].strip("[]")
        if host:
            hosts.append(host)
    return hosts


def _resolve_peer_host(host):
    if _IPV4_RE.match(host or ""):
        return host
    for cmd in (["getent", "ahostsv4", host], ["getent", "hosts", host]):
        try:
            out = subprocess.check_output(cmd, text=True, timeout=5)
        except Exception:
            continue
        for line in out.splitlines():
            ip = line.split()[0] if line.split() else ""
            if _IPV4_RE.match(ip):
                return ip
    return ""


def _conf_endpoint_hosts():
    hosts = []
    conf_dir = "/etc/wireguard"
    if not os.path.isdir(conf_dir):
        return hosts
    for name in sorted(os.listdir(conf_dir)):
        if not (name.startswith("wg") and name.endswith(".conf")):
            continue
        try:
            with open(os.path.join(conf_dir, name)) as handle:
                hosts.extend(peer_endpoint_hosts(handle.read()))
        except Exception:
            continue
    return hosts


def _wg_show_peer_ips():
    peers = set()
    try:
        out = subprocess.check_output(["wg", "show", "all", "endpoints"], text=True, timeout=3)
    except Exception:
        return peers
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and ":" in parts[-1]:
            host = parts[-1].rsplit(":", 1)[0].strip("[]")
            if _IPV4_RE.match(host):
                peers.add(host)
    return peers


def _s2s_peer_ips():
    """Public IPs of WireGuard peers, taken from DNS when the endpoint is a name."""
    peers = set()
    for host in _conf_endpoint_hosts():
        ip = _resolve_peer_host(host)
        if ip:
            peers.add(ip)
    if peers:
        return sorted(peers)
    peers.update(_wg_show_peer_ips())
    if not peers:
        peers.add("94.71.89.93")
    return sorted(peers)


def _apply_ipv6_wan_drop(wan):
    """IPv6 had policy ACCEPT and no GeoIP — scanners hit [::]:22."""
    chain = "FGUARD_INPUT6"
    subprocess.run("ip6tables -N %s 2>/dev/null" % chain, shell=True)
    subprocess.run("ip6tables -F %s" % chain, shell=True)
    subprocess.run("ip6tables -A %s -m state --state ESTABLISHED,RELATED -j ACCEPT" % chain, shell=True)
    subprocess.run("ip6tables -A %s -i lo -j ACCEPT" % chain, shell=True)
    subprocess.run("ip6tables -A %s -p ipv6-icmp -j ACCEPT" % chain, shell=True)
    subprocess.run("ip6tables -A %s -i %s -p udp --dport 546 -j ACCEPT" % (chain, wan), shell=True)
    subprocess.run("ip6tables -A %s ! -i %s -j RETURN" % (chain, wan), shell=True)
    subprocess.run("ip6tables -A %s -i %s -j DROP" % (chain, wan), shell=True)
    subprocess.run("ip6tables -D INPUT -j %s 2>/dev/null" % chain, shell=True)
    subprocess.run("ip6tables -I INPUT 1 -j %s" % chain, shell=True)


def _ensure_input_jump():
    """Geo chain must be first in INPUT. A jump at the bottom is a no-op
    because UDP 500/4500 and LAN ACCEPTs already matched."""
    subprocess.run("iptables -N %s 2>/dev/null" % CHAIN, shell=True)
    subprocess.run("iptables -D INPUT -j %s 2>/dev/null" % CHAIN, shell=True)
    subprocess.run("iptables -I INPUT 1 -j %s" % CHAIN, shell=True)


def _ensure_ipset_bin():
    """Geoblock needs the ipset userspace tool; install quietly if missing."""
    if not IS_LINUX:
        return False
    ok, _, _ = run(["which", "ipset"])
    if ok:
        return True
    run(["apt-get", "install", "-y", "ipset"], timeout=180)
    ok, _, _ = run(["which", "ipset"])
    return bool(ok)


def restore_geoblock():
    """Re-hook saved ipset after boot/restart without re-downloading CIDRs."""
    _ensure_ipset_bin()
    if not IS_LINUX:
        return False, "Not Linux"
    if database.get_setting("geoblock_enabled", "0") != "1":
        return False, "disabled"
    r = subprocess.run("ipset list %s -name" % IPSET_NAME, shell=True, capture_output=True)
    if r.returncode != 0:
        if os.path.isfile(IPSET_SAVE):
            subprocess.run("ipset restore -f %s" % IPSET_SAVE, shell=True)
        r = subprocess.run("ipset list %s -name" % IPSET_NAME, shell=True, capture_output=True)
        if r.returncode != 0:
            return False, "ipset missing — click Apply in GeoIP Blocking"
    _apply_chain_rules(_get_wan_iface())
    return True, "Geoblock restored"


def remove_geoblock():
    """Remove geoblock — restore open access."""
    if not IS_LINUX:
        return False, "Not Linux"

    wan = _get_wan_iface()

    # Rebuild chain without geoblock
    subprocess.run("iptables -F %s" % CHAIN, shell=True)
    subprocess.run("iptables -A %s -m state --state RELATED,ESTABLISHED -j ACCEPT" % CHAIN, shell=True)
    subprocess.run("iptables -A %s ! -i %s -j RETURN" % (CHAIN, wan), shell=True)

    # Remove ipset
    subprocess.run("ipset destroy %s 2>/dev/null" % IPSET_NAME, shell=True)

    database.set_setting("geoblock_enabled", "0")
    database.add_log("INFO", details="Geoblock removed")
    return True, "Geoblock removed"


def get_status():
    enabled = database.get_setting("geoblock_enabled", "0") == "1"
    ipset_ok = subprocess.run("ipset list %s -name 2>/dev/null" % IPSET_NAME,
                              shell=True, capture_output=True).returncode == 0
    count = 0
    if ipset_ok:
        out = subprocess.run("ipset list %s | grep -c '/'" % IPSET_NAME,
                             shell=True, capture_output=True, text=True).stdout.strip()
        try:
            count = int(out)
        except Exception:
            pass
    allowed = _get_allowed_countries()
    return {
        "enabled": enabled,
        "ipset_active": ipset_ok,
        "cidr_count": count,
        "allowed_countries": allowed,
        "blocked_count": 249 - len(allowed),
    }


def patch_vpn_boot_script(path="/usr/local/bin/fguard-geoblock-rules.sh"):
    """Keep SSL VPN port 1194 open in the boot script.

    Edits the file only. Does not run iptables and does not rebuild the
    live chain.
    """
    if not os.path.isfile(path):
        return False
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except Exception:
        return False
    if "--dport 1194 -j ACCEPT" in text:
        return False
    needle = "iptables -A $CHAIN -i $WAN -j DROP"
    if needle not in text:
        return False
    insert = (
        "iptables -A $CHAIN -i $WAN -p udp --dport 1194 -j ACCEPT\n"
        "iptables -A $CHAIN -i $WAN -p tcp --dport 1194 -j ACCEPT\n"
    )
    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text.replace(needle, insert + needle, 1))
    except Exception:
        return False
    return True


def _install_persistence():
    """Create systemd services that restore ipset and rebuild iptables chain on boot."""
    # 1. ipset restore service — runs BEFORE netfilter-persistent and chain rebuild
    ipset_svc = """\
[Unit]
Description=FGUARD GeoBlock ipset restore
Before=netfilter-persistent.service fguard-geoblock-rules.service
After=network.target
DefaultDependencies=no

[Service]
Type=oneshot
ExecStart=/sbin/ipset restore -f /etc/ipset.d/geo_allowed.ipset
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
"""
    with open("/etc/systemd/system/fguard-geoblock.service", "w") as f:
        f.write(ipset_svc)

    # 2. iptables chain rebuild script — writes FGUARD_INPUT rules after ipset is ready
    wan = _get_wan_iface()
    rules_script = """\
#!/bin/bash
# FGUARD — Rebuild FGUARD_INPUT geoblock rules on boot
WAN={wan}
CHAIN=FGUARD_INPUT
IPSET=geo_allowed

if ! ipset list $IPSET -name &>/dev/null; then
    echo "fguard-geoblock-rules: ipset $IPSET not found, skipping" | systemd-cat -t fguard
    exit 1
fi

iptables -F $CHAIN 2>/dev/null
iptables -N $CHAIN 2>/dev/null
iptables -A $CHAIN -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -A $CHAIN -i lo -j ACCEPT
iptables -A $CHAIN -i $WAN -s 10.0.0.0/8 -j RETURN
iptables -A $CHAIN -i $WAN -s 172.16.0.0/12 -j RETURN
iptables -A $CHAIN -i $WAN -s 192.168.0.0/16 -j RETURN
iptables -A $CHAIN ! -i $WAN -j RETURN
iptables -A $CHAIN -i $WAN -p udp --dport 1194 -j ACCEPT
iptables -A $CHAIN -i $WAN -p tcp --dport 1194 -j ACCEPT
iptables -A $CHAIN -i $WAN -m set --match-set $IPSET src -j RETURN
iptables -A $CHAIN -i $WAN -j DROP
iptables -D INPUT -j $CHAIN 2>/dev/null
iptables -I INPUT 1 -j $CHAIN
echo "fguard-geoblock-rules: FGUARD_INPUT rebuilt (wan=$WAN, ipset=$IPSET)" | systemd-cat -t fguard
""".format(wan=wan)

    with open("/usr/local/bin/fguard-geoblock-rules.sh", "w") as f:
        f.write(rules_script)
    subprocess.run("chmod +x /usr/local/bin/fguard-geoblock-rules.sh", shell=True)

    # 3. chain rebuild service — runs AFTER ipset restore and netfilter-persistent
    chain_svc = """\
[Unit]
Description=FGUARD GeoBlock iptables chain rebuild
After=fguard-geoblock.service netfilter-persistent.service network.target
Requires=fguard-geoblock.service

[Service]
Type=oneshot
WorkingDirectory=/opt/fguard
Environment=PYTHONPATH=/opt/fguard
ExecStart=/usr/bin/python3 -c "from core.geoblock import restore_geoblock; restore_geoblock()"
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
"""
    with open("/etc/systemd/system/fguard-geoblock-rules.service", "w") as f:
        f.write(chain_svc)

    subprocess.run(
        "systemctl daemon-reload && "
        "systemctl enable fguard-geoblock && "
        "systemctl enable fguard-geoblock-rules",
        shell=True
    )
