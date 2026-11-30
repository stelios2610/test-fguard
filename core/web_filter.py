"""Web Filter - domain blocking via dnsmasq (Linux) or hosts file (Windows)."""
import os
import re
import subprocess
from db import database
from core.platform import IS_LINUX, run

HOSTS_PATH      = "/etc/hosts" if IS_LINUX else r"C:\Windows\System32\drivers\etc\hosts"
DNSMASQ_FILTER  = "/etc/dnsmasq.d/fguard-filter.conf"
MARKER_BEGIN    = "# FGUARD Web Filter BEGIN"
MARKER_END      = "# FGUARD Web Filter END"

BUILTIN_CATEGORIES = {
    "Adult Content": [
        "pornhub.com", "xvideos.com", "xnxx.com", "redtube.com", "youporn.com",
        "tube8.com", "xhamster.com", "beeg.com", "brazzers.com", "hentai.tv",
        "porn.com", "sex.com", "adult.com", "xxx.com",
    ],
    "Gambling": [
        "bet365.com", "pokerstars.com", "888casino.com", "betway.com",
        "draftkings.com", "fanduel.com", "caesarsonline.com", "unibet.com",
        "paddypower.com", "williamhill.com", "ladbrokes.com", "bwin.com",
    ],
    "Social Media": [
        "facebook.com", "instagram.com", "twitter.com", "x.com",
        "tiktok.com", "snapchat.com", "pinterest.com", "linkedin.com",
        "reddit.com", "tumblr.com", "discord.com", "telegram.org",
        "whatsapp.com", "threads.net", "mastodon.social", "vk.com",
    ],
    "Streaming": [
        "netflix.com", "youtube.com", "twitch.tv", "hulu.com",
        "disneyplus.com", "primevideo.com", "spotify.com", "soundcloud.com",
        "vimeo.com", "dailymotion.com", "crunchyroll.com", "hbomax.com",
        "peacocktv.com", "paramountplus.com", "appletv.apple.com",
    ],
    "Gaming": [
        "store.steampowered.com", "battle.net", "epicgames.com",
        "roblox.com", "minecraft.net", "origin.com", "ubisoft.com",
        "gog.com", "itch.io", "xbox.com",
    ],
    "Malware": [
        "malware-domain.com", "ransomware.site", "cryptolocker.biz",
        "trojandownloader.net", "botnet-cc.ru",
    ],
    "Phishing": [
        "phishing-example.com", "fake-paypal.com", "secure-login-update.com",
    ],
    "Anonymizers": [
        "hidemyass.com", "vpnbook.com", "hotspotshield.com",
        "torproject.org", "proxyfree.com", "proxysite.com",
        "hide.me", "tunnelbear.com", "protonvpn.com",
    ],
    "Peer-to-peer": [
        "thepiratebay.org", "1337x.to", "rarbg.to", "nyaa.si",
        "torrentz2.eu", "limetorrents.info",
    ],
    "Hacking": [
        "exploitdb.com", "hackforums.net", "nulled.to",
        "crackingking.com", "hackthissite.org",
    ],
    "Ads & Tracking": [
        "doubleclick.net", "googleadservices.com", "googlesyndication.com",
        "scorecardresearch.com", "quantserve.com", "adnxs.com", "adsrvr.org",
        "moatads.com", "outbrain.com", "taboola.com", "advertising.com",
        "ads.yahoo.com", "cdn.taboola.com", "pixel.advertising.com",
        "criteo.com", "pubmatic.com", "rubiconproject.com",
    ],
}


def _normalize_domain(pattern):
    pattern = re.sub(r"^https?://", "", str(pattern or "").strip().lower()).split("/")[0]
    if pattern.startswith("*."):
        pattern = pattern[2:]
    return pattern.strip(".")


def domains_overlap(left, right):
    """True when blocking one name would also catch the other."""
    left = _normalize_domain(left)
    right = _normalize_domain(right)
    if not left or not right:
        return False
    return left == right or left.endswith("." + right) or right.endswith("." + left)


def without_allows(blocked, allowed):
    """Drop block entries that would also catch a name left open."""
    allowed = [item for item in (allowed or []) if _normalize_domain(item)]
    return [item for item in blocked if not any(domains_overlap(item, allow) for allow in allowed)]


def open_domains():
    """Names the web blocker left open: a category turned off, or an ALLOW filter."""
    categories = {c["name"]: c["enabled"] for c in database.get_web_categories()}
    opened = set()
    for cat, domains in BUILTIN_CATEGORIES.items():
        if not categories.get(cat, 1):
            opened.update(_normalize_domain(domain) for domain in domains)
    for row in database.get_web_filters():
        if row["enabled"] and row["action"] == "ALLOW":
            name = _normalize_domain(row["pattern"])
            if name:
                opened.add(name)
    opened.discard("")
    return opened


def _get_blocked_domains():
    """Collect enabled blocks, then take off anything the web blocker left open."""
    blocked = set()
    categories = {c["name"]: c["enabled"] for c in database.get_web_categories()}
    for cat, domains in BUILTIN_CATEGORIES.items():
        if categories.get(cat, 1):
            blocked.update(_normalize_domain(domain) for domain in domains)
    allows = []
    for row in database.get_web_filters():
        if not row["enabled"]:
            continue
        name = _normalize_domain(row["pattern"])
        if not name:
            continue
        if row["action"] == "BLOCK":
            blocked.add(name)
        elif row["action"] == "ALLOW":
            allows.append(name)
    blocked.discard("")
    return set(without_allows(blocked, allows))


# ── dnsmasq filter (Linux primary method) ────────────────────────────────────

def _write_dnsmasq_filter(domains):
    """Write /etc/dnsmasq.d/fguard-filter.conf with address= entries."""
    lines = ["# FGUARD Web Filter — auto-generated", ""]
    for domain in sorted(domains):
        lines.append(f"address=/{domain}/0.0.0.0")
        lines.append(f"address=/{domain}/::")   # IPv6
    try:
        with open(DNSMASQ_FILTER, "w") as f:
            f.write("\n".join(lines) + "\n")
        return True, f"{len(domains)} domains written to dnsmasq"
    except Exception as e:
        return False, str(e)


def _remove_dnsmasq_filter():
    try:
        if os.path.isfile(DNSMASQ_FILTER):
            os.unlink(DNSMASQ_FILTER)
        return True, "dnsmasq filter removed"
    except Exception as e:
        return False, str(e)


# ── hosts file (fallback / Windows) ──────────────────────────────────────────

def _read_hosts():
    try:
        with open(HOSTS_PATH, "r", encoding="utf-8") as f:
            return f.read()
    except PermissionError:
        return None
    except FileNotFoundError:
        return ""


def _write_hosts(content):
    try:
        with open(HOSTS_PATH, "w", encoding="utf-8") as f:
            f.write(content)
        return True, "OK"
    except PermissionError:
        msg = "Permission denied — run as root" if IS_LINUX else "Permission denied — run as Administrator"
        return False, msg
    except Exception as e:
        return False, str(e)


def _strip_fguard_block(content):
    lines, result, inside = content.splitlines(keepends=True), [], False
    for line in lines:
        if MARKER_BEGIN in line:
            inside = True; continue
        if MARKER_END in line:
            inside = False; continue
        if not inside:
            result.append(line)
    return "".join(result)


def hosts_block_lines(domains):
    """Dead addresses for the hosts file. Empty while the certificate must be shown."""
    lines = []
    for domain in sorted(domains or []):
        lines.append("0.0.0.0 %s" % domain)
        lines.append("0.0.0.0 www.%s" % domain)
    return lines


def _write_hosts_filter(domains):
    current = _read_hosts()
    if current is None:
        return False, "Cannot read hosts file (permission denied)"
    clean = _strip_fguard_block(current)
    if not clean.endswith("\n"):
        clean += "\n"
    block_lines = ["\n%s\n" % MARKER_BEGIN]
    for line in hosts_block_lines(domains):
        block_lines.append(line + "\n")
    block_lines.append("%s\n" % MARKER_END)
    return _write_hosts(clean + "".join(block_lines))


# ── DNS redirect (force all LAN DNS through dnsmasq) ─────────────────────────

def _get_lan_interfaces():
    """Return list of LAN interface names from DHCP configs + enabled VLANs."""
    ifaces = []
    for cfg in database.get_dhcp_configs():
        if cfg.get("enabled") and cfg.get("interface"):
            ifaces.append(cfg["interface"])
    for v in database.get_vlans():
        if v.get("enabled"):
            ifaces.append(f"{v['parent_interface']}.{v['vlan_id']}")
    return list(dict.fromkeys(ifaces))  # deduplicate, preserve order


WF_CHAIN = "FGUARD_WEBFILTER"


def _apply_service_bypass():
    try:
        from core.service_bypass import apply as apply_service_bypass
        apply_service_bypass()
    except Exception:
        return


def _apply_dns_redirect():
    """Force all DNS queries from LAN clients through local dnsmasq."""
    for iface in _get_lan_interfaces():
        for proto in ("udp", "tcp"):
            ok, _, _ = run(["iptables", "-t", "nat", "-C", "PREROUTING",
                            "-i", iface, "-p", proto, "--dport", "53", "-j", "REDIRECT", "--to-port", "53"])
            if not ok:
                run(["iptables", "-t", "nat", "-A", "PREROUTING",
                     "-i", iface, "-p", proto, "--dport", "53", "-j", "REDIRECT", "--to-port", "53"])
    _apply_forward_bypass_blocks()
    _apply_service_bypass()


def _remove_dns_redirect():
    for iface in _get_lan_interfaces():
        for proto in ("udp", "tcp"):
            run(["iptables", "-t", "nat", "-D", "PREROUTING",
                 "-i", iface, "-p", proto, "--dport", "53", "-j", "REDIRECT", "--to-port", "53"])
        for proto in ("tcp", "udp"):
            run(["iptables", "-D", "FORWARD",
                 "-i", iface, "-p", proto, "--dport", "853", "-j", "DROP"])
    run(["iptables", "-D", "FORWARD", "-j", WF_CHAIN])
    wan = _wan_iface()
    for iface in _get_lan_interfaces():
        run(["iptables", "-D", "FORWARD", "-i", iface, "-o", wan, "-j", WF_CHAIN])
    run(["iptables", "-F", WF_CHAIN])
    run(["iptables", "-X", WF_CHAIN])


# ── DoH blocking (force DNS-over-HTTPS clients back to plain DNS) ─────────────

# Known DoH provider IPs — blocking port 443 to these forces clients to fall
# back to plain DNS (port 53), which is then intercepted by the PREROUTING rule.
_DOH_IPS = [
    "8.8.8.8", "8.8.4.4",           # Google
    "1.1.1.1", "1.0.0.1",           # Cloudflare
    "9.9.9.9", "149.112.112.112",   # Quad9
    "208.67.222.222", "208.67.220.220",  # OpenDNS
    "94.140.14.14", "94.140.15.15", # AdGuard
]


def _wan_iface():
    ok, out, _ = run(["ip", "route", "show", "default"])
    parts = (out or "").split()
    if "dev" in parts:
        return parts[parts.index("dev") + 1]
    return "ens1"


def _apply_forward_bypass_blocks():
    """DoH / DoT / QUIC drops for LAN→WAN only.

    Must not sit in front of tun0 (SSL VPN) or LAN→10.16.0.0/24 (remote
    SSL VPN / AD). A bare `-j WEBFILTER` at FORWARD #1 plus udp/443 DROP
    breaks OpenVPN and site-to-site HTTPS.
    """
    wan = _wan_iface()
    run(["iptables", "-N", WF_CHAIN])
    run(["iptables", "-F", WF_CHAIN])
    run(["iptables", "-A", WF_CHAIN, "-i", "tun0", "-j", "RETURN"])
    run(["iptables", "-A", WF_CHAIN, "-o", "tun0", "-j", "RETURN"])
    run(["iptables", "-A", WF_CHAIN, "-d", "10.16.0.0/24", "-j", "RETURN"])
    run(["iptables", "-A", WF_CHAIN, "-s", "10.16.0.0/24", "-j", "RETURN"])
    run(["iptables", "-A", WF_CHAIN, "-d", "10.8.0.0/24", "-j", "RETURN"])
    run(["iptables", "-A", WF_CHAIN, "-s", "10.8.0.0/24", "-j", "RETURN"])
    for iface in _get_lan_interfaces():
        run(["iptables", "-A", WF_CHAIN, "-i", iface, "-p", "udp",
             "--dport", "443", "-j", "DROP"])
        for proto in ("tcp", "udp"):
            run(["iptables", "-A", WF_CHAIN, "-i", iface, "-p", proto,
                 "--dport", "853", "-j", "DROP"])
        for ip in _DOH_IPS:
            for proto in ("tcp", "udp"):
                run(["iptables", "-A", WF_CHAIN, "-i", iface, "-p", proto,
                     "-d", ip, "--dport", "443", "-j", "DROP"])
    run(["iptables", "-A", WF_CHAIN, "-j", "RETURN"])
    run(["iptables", "-D", "FORWARD", "-j", WF_CHAIN])
    for iface in _get_lan_interfaces():
        run(["iptables", "-D", "FORWARD", "-i", iface, "-o", wan, "-j", WF_CHAIN])
        run(["iptables", "-I", "FORWARD", "1", "-i", iface, "-o", wan, "-j", WF_CHAIN])
    # This insert sits at FORWARD #1. Move the app chain back ahead of the
    # LAN→WAN accept. It returns traffic that belongs to other sites.
    try:
        from core import app_control
        app_control.reseat_appblock()
    except Exception:
        pass


def _apply_doh_block():
    _apply_forward_bypass_blocks()


def _remove_doh_block():
    for iface in _get_lan_interfaces():
        for ip in _DOH_IPS:
            for proto in ("tcp", "udp"):
                run(["iptables", "-D", "FORWARD",
                     "-i", iface, "-p", proto, "-d", ip, "--dport", "443", "-j", "DROP"])


# ── QUIC blocking (force HTTP/3 clients back to HTTP/2 so DNS is re-resolved) ─
# Browsers fall back to TCP:443 (HTTP/2) automatically when UDP:443 is dropped.
# HTTP/2 requires a fresh DNS lookup → dnsmasq intercepts → blocked domains fail.

def _apply_quic_block():
    _apply_forward_bypass_blocks()


def _remove_quic_block():
    for iface in _get_lan_interfaces():
        run(["iptables", "-D", "FORWARD",
             "-i", iface, "-p", "udp", "--dport", "443", "-j", "DROP"])


# ── Public API ────────────────────────────────────────────────────────────────

def apply_filters():
    """Apply web filter. On Linux: dnsmasq + hosts. On Windows: hosts only."""
    if database.get_setting("web_filter_enabled", "1") != "1":
        return remove_filters()

    domains = _get_blocked_domains()

    if IS_LINUX:
        show_certificate = False
        try:
            from core.traffic_security import tls_certificate_blocks, use_certificate_for_blocks
            show_certificate = tls_certificate_blocks()
        except Exception:
            show_certificate = False
        if show_certificate:
            ok, msg = _write_dnsmasq_filter([])
            _write_hosts_filter([])
            use_certificate_for_blocks()
        else:
            ok, msg = _write_dnsmasq_filter(domains)
            _write_hosts_filter(domains)
        run(["systemctl", "restart", "dnsmasq"])
        _apply_dns_redirect()
        database.add_log("INFO", details=f"Web filter applied: {len(domains)} domains blocked via dnsmasq + DoH/QUIC blocked")
        _sync_inspection_policy()
        return ok, msg

    ok, msg = _write_hosts_filter(domains)
    if ok:
        database.add_log("INFO", details=f"Web filter applied: {len(domains)} domains blocked via hosts file")
    _sync_inspection_policy()
    return ok, msg


def _sync_inspection_policy():
    """Category feeds follow the web blocker. HTTPS inspection still shows its certificate."""
    try:
        from core import traffic_security
        traffic_security.refresh_web_blocker_policy()
    except Exception:
        pass


def remove_filters():
    """Remove web filter."""
    if IS_LINUX:
        _remove_dnsmasq_filter()
        _remove_dns_redirect()
        _remove_doh_block()
        _remove_quic_block()
        run(["systemctl", "restart", "dnsmasq"])
    current = _read_hosts()
    if current:
        _write_hosts(_strip_fguard_block(current))
    database.add_log("INFO", details="Web filter removed")
    return True, "Web filter removed"


def flush_dns():
    """Flush DNS cache."""
    try:
        if IS_LINUX:
            run(["systemctl", "restart", "dnsmasq"])
            for cmd in [["resolvectl", "flush-caches"], ["systemd-resolve", "--flush-caches"]]:
                subprocess.run(cmd, capture_output=True, timeout=5)
            return True
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=10)
        return True
    except Exception:
        return False


def get_blocked_count():
    return len(_get_blocked_domains())


def get_hosts_status():
    if IS_LINUX and os.path.isfile(DNSMASQ_FILTER):
        try:
            lines = [l for l in open(DNSMASQ_FILTER).readlines() if l.startswith("address=")]
            # Each domain has 2 lines (IPv4 + IPv6), count unique domains
            domains = len(lines) // 2
            return "active", domains
        except Exception:
            pass
    content = _read_hosts()
    if content is None:
        return "error", 0
    if MARKER_BEGIN in content:
        count = sum(1 for l in content.splitlines() if l.startswith("0.0.0.0"))
        return "active", count
    return "inactive", 0


def apply_proxy_dns():
    """Block proxy-rule domains in dnsmasq. No rules and no file: do not restart DNS."""
    path = "/etc/dnsmasq.d/fguard-proxy.conf"
    try:
        from core.traffic_security import tls_certificate_blocks, use_certificate_for_blocks
        if tls_certificate_blocks():
            if os.path.isfile(path):
                try:
                    os.remove(path)
                except OSError:
                    pass
            use_certificate_for_blocks()
            return True, "Blocked HTTPS shows the firewall certificate"
    except Exception:
        pass
    domains = []
    for rule in database.get_proxy_rules():
        if not rule.get("enabled") or (rule.get("action") or "").upper() != "BLOCK":
            continue
        pattern = (rule.get("pattern") or "").strip().lower().lstrip(".")
        if pattern and " " not in pattern and "/" not in pattern and "." in pattern:
            domains.append(pattern)
    if not domains:
        if os.path.isfile(path) and os.path.getsize(path) > 0:
            try:
                os.remove(path)
            except OSError:
                return False, "Could not remove proxy DNS file"
            if IS_LINUX:
                run(["systemctl", "restart", "dnsmasq"])
        return True, "No proxy domain blocks"
    lines = ["# FGUARD proxy domain blocks"]
    for domain in sorted(set(domains)):
        lines.append(f"address=/{domain}/0.0.0.0")
        lines.append(f"address=/{domain}/::")
    try:
        with open(path, "w") as handle:
            handle.write("\n".join(lines) + "\n")
    except OSError as exc:
        return False, str(exc)
    if IS_LINUX:
        run(["systemctl", "restart", "dnsmasq"])
    return True, f"Blocked {len(set(domains))} proxy domain(s)"
