"""High Availability Manager — VRRP via keepalived + config sync.

Architecture:
  - Two FGUARD nodes: MASTER (priority 100) and BACKUP (priority 90)
  - keepalived manages VRRP: Virtual IP floats to active MASTER
  - On failover, BACKUP becomes MASTER and takes the Virtual IP
  - Config sync: MASTER periodically rsyncs its config/DB to BACKUP
  - On MASTER Save, SSH host key and login trust are established automatically
"""
import os
import base64
import hmac
import ipaddress
import json
import ssl
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime
from db import database
from core.platform import IS_LINUX, run

KEEPALIVED_CONF = "/etc/keepalived/keepalived.conf"
KEEPALIVED_D    = "/etc/keepalived/keepalived.d"
NOTIFY_SCRIPT   = "/etc/keepalived/fguard-notify.sh"


def _ha_log(level, details):
    """Best-effort DB log — never abort failover if sqlite is malformed."""
    try:
        database.add_log(level, details=details)
    except Exception:
        try:
            run(["logger", "-t", "fguard-ha", "%s %s" % (level, details)], timeout=3)
        except Exception:
            pass
CHECK_SCRIPT    = "/etc/keepalived/fguard-ha-check.sh"
KNOWN_HOSTS     = "/etc/fguard/ha_known_hosts"
SSH_DIR         = "/root/.ssh"
SSH_KEY_PATH    = os.path.join(SSH_DIR, "id_ed25519")
SSH_PUB_PATH    = SSH_KEY_PATH + ".pub"
AUTHORIZED_KEYS = os.path.join(SSH_DIR, "authorized_keys")
HOST_KEY_TYPES = {
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
}
DEFAULT_VRRP_PASSWORD = "AegisHA"
HA_TRUST_MARKER = "fguard-ha-master"


# ═══════════════════════════════════════════════════════════════════════════════
# keepalived config generation
# ═══════════════════════════════════════════════════════════════════════════════

def _iface_primary_ipv4(iface, exclude=None):
    """First non-VIP IPv4 on iface — used as VRRP unicast source."""
    exclude = {str(x).strip() for x in (exclude or []) if x}
    if not iface:
        return ""
    ok, out, _ = run(["ip", "-4", "-o", "addr", "show", "dev", iface], timeout=5)
    if not ok:
        return ""
    for line in (out or "").splitlines():
        parts = line.split()
        if "inet" not in parts:
            continue
        addr = parts[parts.index("inet") + 1].split("/")[0].strip()
        if addr and addr not in exclude:
            return addr
    return ""


def write_keepalived_config():
    """Generate /etc/keepalived/keepalived.conf from DB settings."""
    cfg = database.get_ha_config()
    if not cfg or not cfg.get("enabled"):
        return False, "HA not enabled"

    role        = cfg.get("role", "MASTER")
    iface       = cfg.get("interface", "eth1")
    vip         = cfg.get("virtual_ip", "")
    vip_mask    = cfg.get("virtual_ip_mask", 24)
    wan_iface   = (cfg.get("wan_interface") or "").strip()
    wan_vip     = (cfg.get("wan_virtual_ip") or "").strip()
    wan_mask    = int(cfg.get("wan_virtual_ip_mask") or 24)
    wan_peer_ip = (
        (cfg.get("wan_peer_ip") or "").strip()
        or (database.get_setting("ha_wan_peer_ip", "") or "").strip()
    )
    if wan_vip and not wan_iface:
        wan_iface = (database.get_setting("wan_interface", "") or "").strip()
        if wan_iface:
            database.save_ha_config(wan_interface=wan_iface)
    router_id   = int(cfg.get("router_id", 51) or 51)
    try:
        priority = int(cfg.get("priority") or (100 if role == "MASTER" else 90))
    except (TypeError, ValueError):
        priority = 100 if role == "MASTER" else 90
    # Keep MASTER above BACKUP even if the GUI saved inverted priorities.
    if role == "MASTER" and priority < 100:
        priority = 100
        try:
            database.save_ha_config(priority=priority)
        except Exception:
            pass
    elif role == "BACKUP" and priority > 90:
        priority = 90
        try:
            database.save_ha_config(priority=priority)
        except Exception:
            pass
    advert      = cfg.get("advert_interval", 1)
    auth_pass   = (cfg.get("auth_pass") or "").strip()
    preempt     = "preempt" if cfg.get("preempt", 1) else "nopreempt"

    if not vip:
        return False, "Virtual IP is required"
    if not auth_pass or auth_pass == DEFAULT_VRRP_PASSWORD:
        return False, "Set a VRRP auth password on both nodes before starting HA"
    if wan_vip and not wan_iface:
        return False, "WAN interface is required when WAN Virtual IP is set"
    if wan_vip:
        try:
            ipaddress.ip_address(wan_vip)
        except ValueError:
            return False, "WAN Virtual IP must be an IPv4 address"
        if wan_mask < 1 or wan_mask > 32:
            return False, "WAN VIP prefix must be 1-32"
        wan_rid = router_id + 1
        if wan_rid > 255:
            wan_rid = max(1, router_id - 1)
        if wan_rid == router_id:
            return False, "Cannot derive a second VRRP router id for WAN VIP"

    for path in (KEEPALIVED_CONF, CHECK_SCRIPT, NOTIFY_SCRIPT):
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
    _write_check_script()
    _write_notify_script()

    wan_block = ""
    if wan_vip and wan_iface:
        # Second VRRP instance on WAN — shared external IP for inbound VPN.
        # Notify stays on the LAN instance only so activate/demote runs once.
        # Hyper-V / cloud WAN often drops VRRP multicast — use unicast when peer known.
        local_wan = _iface_primary_ipv4(wan_iface, exclude=[wan_vip])
        wan_unicast = ""
        if wan_peer_ip and local_wan and wan_peer_ip != local_wan:
            wan_unicast = f"""
    unicast_src_ip {local_wan}
    unicast_peer {{
        {wan_peer_ip}
    }}
"""
        wan_block = f"""
vrrp_instance AEGIS_HA_WAN {{
    state {role}
    interface {wan_iface}
    virtual_router_id {wan_rid}
    priority {priority}
    advert_int {advert}
    {preempt}
    # Soft GARP: 1 pkt / 5s — 10s×5 storm caused rhythmic drops that kicked SSL/S2S
    garp_master_delay 1
    garp_master_repeat 1
    garp_master_refresh 5
{wan_unicast}
    authentication {{
        auth_type PASS
        auth_pass {auth_pass[:8]}
    }}

    virtual_ipaddress {{
        {wan_vip}/{wan_mask}
    }}

    track_script {{
        chk_fguard
    }}
}}
"""

    conf = f"""# FGUARD HA — keepalived config
# Generated: {datetime.now().isoformat()}
# Role: {role}

global_defs {{
    router_id FGUARD_{role}
    script_user root
    enable_script_security
}}

vrrp_script chk_fguard {{
    script "{CHECK_SCRIPT}"
    interval 2
    weight -20
    fall 2
    rise 2
}}

vrrp_instance AEGIS_HA {{
    state {role}
    interface {iface}
    virtual_router_id {router_id}
    priority {priority}
    advert_int {advert}
    {preempt}
    # Hyper-V sticky ARP needs refresh, but 10s×repeat5 caused ~1/5 timeouts
    # that dropped SSL/S2S sessions. One GARP every 5s is enough.
    garp_master_delay 1
    garp_master_repeat 1
    garp_master_refresh 5

    authentication {{
        auth_type PASS
        auth_pass {auth_pass[:8]}
    }}

    virtual_ipaddress {{
        {vip}/{vip_mask}
    }}

    track_script {{
        chk_fguard
    }}

    notify "{NOTIFY_SCRIPT}"
}}
{wan_block}
"""

    try:
        with open(KEEPALIVED_CONF, "w") as f:
            f.write(conf)
        return True, KEEPALIVED_CONF
    except Exception as e:
        return False, str(e)


def _write_check_script():
    """Health check accepts either fguard or aegisguard as the live unit."""
    script = """#!/bin/bash
# FGUARD HA health check for keepalived.
# Older installs run as aegisguard; newer ones as fguard.
if systemctl is-active --quiet fguard; then
    exit 0
fi
if systemctl is-active --quiet aegisguard; then
    exit 0
fi
exit 1
"""
    try:
        with open(CHECK_SCRIPT, "w") as f:
            f.write(script)
        os.chmod(CHECK_SCRIPT, 0o755)
    except Exception:
        pass


def _write_notify_script():
    """Write the VRRP state-change notification script."""
    import re
    wan_iface = (_resolve_wan_iface() or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9._:-]+", wan_iface or ""):
        wan_iface = ""
    if wan_iface:
        nat_line = (
            "iptables -t nat -A POSTROUTING -o %s -j MASQUERADE 2>/dev/null || true"
            % wan_iface
        )
    else:
        # activate_failover_services -> ensure_nat_rules uses settings WAN NIC
        nat_line = "true"
    script = """#!/bin/bash
# FGUARD VRRP notify script
# Called by keepalived on state change
# Args: $1=instance $2=state $3=priority

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

TYPE=$1
NAME=$2
STATE=$3
ROOT=/opt/fguard
[ -d /opt/aegisguard ] && [ ! -d /opt/fguard ] && ROOT=/opt/aegisguard
[ -L /opt/fguard ] && ROOT=/opt/fguard

start_firewall() {
    if systemctl list-unit-files aegisguard.service >/dev/null 2>&1 && \\
       systemctl is-enabled --quiet aegisguard 2>/dev/null; then
        systemctl start aegisguard 2>/dev/null || true
    else
        systemctl start fguard 2>/dev/null || true
        systemctl start aegisguard 2>/dev/null || true
    fi
}

logger -t fguard-ha "VRRP transition: $NAME -> $STATE"

# Only LAN VRRP instance drives VPN promote/demote (WAN would double-fire).
if [ "$NAME" = "AEGIS_HA_WAN" ]; then
    exit 0
fi

PY=python3
[ -x "$ROOT/venv/bin/python" ] && PY="$ROOT/venv/bin/python"

run_ha_hook() {
    local fn="$1"
    ( cd "$ROOT" && "$PY" -c "
import sys
sys.path.insert(0, '$ROOT')
from core.ha_manager import $fn
$fn()
" ) 2>&1 | logger -t fguard-ha || true
}

case "$STATE" in
    MASTER)
        # We became master — firewall, VLANs, and VPNs come up here
        start_firewall
        systemctl start dnsmasq 2>/dev/null
        # Re-apply NAT masquerade on the configured WAN NIC (not hard-coded eth0)
        %s
        run_ha_hook activate_failover_services
        ;;
    BACKUP)
        run_ha_hook demote_failover_services
        ;;
    FAULT)
        run_ha_hook demote_failover_services
        ;;
    STOP)
        # keepalived stop/crash: VIP may still linger — force demote so peer SA dies
        run_ha_hook demote_failover_services_stop
        ;;
esac
""" % nat_line
    try:
        with open(NOTIFY_SCRIPT, "w") as f:
            f.write(script)
        os.chmod(NOTIFY_SCRIPT, 0o755)
    except Exception:
        pass


# ═══════════════════════════════════════════════════════════════════════════════
# keepalived service control
# ═══════════════════════════════════════════════════════════════════════════════

def _resolve_wan_iface(cfg=None):
    """WAN NIC for the floating VIP — DB, settings, then default route."""
    cfg = cfg or database.get_ha_config() or {}
    wan_iface = (cfg.get("wan_interface") or "").strip()
    if wan_iface:
        return wan_iface
    wan_iface = (database.get_setting("wan_interface", "") or "").strip()
    if wan_iface:
        return wan_iface
    try:
        ok, out, _ = run(["ip", "route", "show", "default"], timeout=3)
        tokens = (out or "").split()
        if "dev" in tokens:
            return tokens[tokens.index("dev") + 1]
    except Exception:
        pass
    return ""


def keepalived_has_wan_instance():
    """True when keepalived.conf already contains the WAN VRRP block."""
    try:
        with open(KEEPALIVED_CONF, "r", encoding="utf-8") as handle:
            text = handle.read()
        return "AEGIS_HA_WAN" in text
    except Exception:
        return False


def reload_keepalived_config():
    """Rewrite keepalived.conf (incl. WAN VIP) and reload the daemon."""
    if not IS_LINUX:
        return False, "HA requires Linux"
    cfg = database.get_ha_config() or {}
    wan_vip = (cfg.get("wan_virtual_ip") or "").strip()
    if wan_vip and not (cfg.get("wan_interface") or "").strip():
        resolved = _resolve_wan_iface(cfg)
        if resolved:
            database.save_ha_config(wan_interface=resolved)
    ok, msg = write_keepalived_config()
    if not ok:
        return False, msg
    ok_r, out, err = run(["systemctl", "reload", "keepalived"], timeout=20)
    if not ok_r:
        ok_r, out, err = run(["systemctl", "restart", "keepalived"], timeout=30)
    if not ok_r:
        return False, err or out or "keepalived reload failed"
    return True, "keepalived reloaded"


def _addr_held(ip):
    if not ip:
        return False
    ok, out, _ = run(["ip", "-4", "addr", "show"], timeout=5)
    return ok and (("inet %s/" % ip) in (out or "") or ("inet %s " % ip) in (out or ""))


def _lan_iface(cfg=None):
    cfg = cfg or database.get_ha_config() or {}
    return (
        (cfg.get("interface") or "").strip()
        or (database.get_setting("lan_interface", "eth1") or "eth1")
    ).strip() or "eth1"


def _raw_garp(iface, ip):
    """Send gratuitous ARP reply+request frames (works without arping package)."""
    script = (
        "import socket,struct\n"
        "iface=%r; ip=%r\n"
        "mac=open('/sys/class/net/%%s/address'%%iface).read().strip()\n"
        "macb=bytes.fromhex(mac.replace(':',''))\n"
        "eth=b'\\xff'*6+macb+b'\\x08\\x06'\n"
        "spa=socket.inet_aton(ip)\n"
        "reply=struct.pack('!HHBBH',1,0x0800,6,4,2)+macb+spa+macb+spa\n"
        "req=struct.pack('!HHBBH',1,0x0800,6,4,1)+macb+spa+(b'\\x00'*6)+spa\n"
        "s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW); s.bind((iface,0))\n"
        "for _ in range(8):\n"
        "    s.send(eth+reply); s.send(eth+req)\n"
        "s.close()\n"
    ) % (iface, ip)
    run(["python3", "-c", script], timeout=10)


def announce_lan_vip():
    """Gratuitous ARP for LAN VIP + proxy-ARP for peer node IP after failover.

    Many LAN hosts still use the MASTER node IP (.1) as default gateway instead
    of the floating VIP (.254). When that node is down they ARP for .1 forever
    and VPN/S2S can reach the VIP but not servers like .26. Proxy-ARP the peer
    IP while we hold the VIP so those hosts keep forwarding via us.
    """
    if not IS_LINUX:
        return False, "not linux"
    cfg = database.get_ha_config() or {}
    lan_vip = (cfg.get("virtual_ip") or "").strip().split("/")[0]
    if not lan_vip:
        return False, "no lan vip"
    if not _addr_held(lan_vip):
        return False, "lan vip not held"
    iface = _lan_iface(cfg)
    peer = (cfg.get("peer_ip") or "").strip().split("/")[0]
    run([
        "bash", "-lc",
        (
            "command -v arping >/dev/null && "
            "arping -c 5 -A -I {iface} {vip} || true; "
            "command -v arping >/dev/null && "
            "arping -c 3 -U -I {iface} {vip} || true"
        ).format(iface=iface, vip=lan_vip),
    ], timeout=20)
    try:
        _raw_garp(iface, lan_vip)
    except Exception:
        pass
    if peer and peer != lan_vip and not _addr_held(peer):
        run(["sysctl", "-w", "net.ipv4.conf.%s.proxy_arp=1" % iface], timeout=5)
        run(["ip", "neigh", "replace", "proxy", peer, "dev", iface], timeout=5)
        try:
            _raw_garp(iface, peer)
        except Exception:
            pass
        _ha_log(
            "INFO",
            "HA: proxy-ARP %s on %s (LAN hosts using node IP as gateway)" % (
                peer, iface,
            ),
        )
    _ha_log("INFO", "HA: announced LAN VIP %s on %s" % (lan_vip, iface))
    return True, "announced"


def clear_peer_proxy_arp():
    """Drop peer-IP proxy-ARP installed during promote (safe on demote)."""
    if not IS_LINUX:
        return
    try:
        cfg = database.get_ha_config() or {}
        peer = (cfg.get("peer_ip") or "").strip().split("/")[0]
        iface = _lan_iface(cfg)
        if peer:
            run(["ip", "neigh", "del", "proxy", peer, "dev", iface], timeout=5)
    except Exception:
        pass


def ensure_wan_vip_on_active():
    """After becoming MASTER, make sure the WAN VIP is present on this node.

    Never reload/restart keepalived here — that re-enters BACKUP(init) mid
    promote, demotes SSL/S2S, and matches the "SSL comes up then LAN dies" bug.
    If VRRP has not placed the WAN VIP yet, pin it with ip addr add.
    """
    if not IS_LINUX:
        return False, "not linux"
    cfg = database.get_ha_config() or {}
    wan_vip = (cfg.get("wan_virtual_ip") or "").strip().split("/")[0]
    if not wan_vip:
        return True, "no wan vip"
    wan_iface = _resolve_wan_iface(cfg)
    if not wan_iface:
        return False, "WAN interface unknown for WAN VIP"
    if not (cfg.get("wan_interface") or "").strip():
        database.save_ha_config(wan_interface=wan_iface)

    if _addr_held(wan_vip):
        return True, "wan vip held"

    # Wait briefly for the WAN VRRP instance (no daemon reload).
    for _ in range(10):
        if _addr_held(wan_vip):
            return True, "wan vip held"
        time.sleep(0.3)

    lan_vip = (cfg.get("virtual_ip") or "").strip().split("/")[0]
    if lan_vip and not _addr_held(lan_vip):
        return False, "not active for wan vip"

    # Keep conf on disk in sync for the next boot, but do not reload now.
    try:
        write_keepalived_config()
    except Exception:
        pass

    wan_mask = int(cfg.get("wan_virtual_ip_mask") or 24)
    run(["ip", "addr", "add", "%s/%s" % (wan_vip, wan_mask), "dev", wan_iface], timeout=10)
    run([
        "bash", "-lc",
        "command -v arping >/dev/null && arping -c 2 -A -I %s %s || true" % (wan_iface, wan_vip),
    ], timeout=10)
    if _addr_held(wan_vip):
        _ha_log(
            "WARN",
            "HA: pinned WAN VIP %s on %s after failover (no keepalived reload)" % (
                wan_vip, wan_iface,
            ),
        )
        return True, "wan vip forced"
    return False, "wan vip still missing"


def apply_ha():
    """Write config and reload keepalived (auto-installs if missing)."""
    if not IS_LINUX:
        return False, "HA requires Linux"

    cfg = database.get_ha_config()
    # MASTER keeps the backup looking like itself (policy clone).
    if (cfg.get("role") or "") == "MASTER":
        database.set_setting("ha_full_policy", "1")
        if not cfg.get("sync_enabled"):
            database.save_ha_config(sync_enabled=1)
        if not (cfg.get("sync_peer") or "").strip() and (cfg.get("peer_ip") or "").strip():
            database.save_ha_config(sync_peer=(cfg.get("peer_ip") or "").strip())

    if (cfg.get("wan_virtual_ip") or "").strip() and not (cfg.get("wan_interface") or "").strip():
        resolved = _resolve_wan_iface(cfg)
        if resolved:
            database.save_ha_config(wan_interface=resolved)

    ok, msg = write_keepalived_config()
    if not ok:
        return False, msg

    # Auto-install keepalived if not present
    ok2, _, _ = run(["which", "keepalived"])
    if not ok2:
        database.add_log("INFO", details="HA: installing keepalived...")
        ok_inst, _, err_inst = run(["apt-get", "install", "-y", "keepalived"], timeout=120)
        if not ok_inst:
            return False, f"Failed to install keepalived: {err_inst}"

    # Session sync package for open connections across failover.
    ok_ct, _, _ = run(["which", "conntrackd"])
    if not ok_ct:
        database.add_log("INFO", details="HA: installing conntrackd...")
        run(["apt-get", "install", "-y", "conntrackd"], timeout=120)

    run(["systemctl", "enable", "keepalived"])
    ok3, out, err = run(["systemctl", "restart", "keepalived"])
    if ok3:
        database.add_log("INFO", details="HA keepalived started/reloaded")
        cfg = database.get_ha_config()
        _start_session_sync(cfg)
        # Cluster-only: SSL replies must use the WAN VIP once keepalived holds it.
        wan_vip = (cfg.get("wan_virtual_ip") or "").strip()
        if cfg.get("enabled") and wan_vip and (cfg.get("role") or "") == "MASTER":
            try:
                from core import ssl_vpn
                time.sleep(1.5)
                ssl_vpn.refresh_for_wan_vip()
            except Exception as exc:
                database.add_log("WARN", details="HA SSL VPN VIP refresh: %s" % exc)
            try:
                from core import rules_engine, network_manager
                rules_engine.sync_all_rules()
                network_manager.ensure_nat_rules()
            except Exception:
                pass
        start_sync()
        if (cfg.get("role") or "") == "MASTER":
            peer = (cfg.get("sync_peer") or cfg.get("peer_ip") or "").strip()
            auth_pass = (cfg.get("auth_pass") or "").strip()
            if peer:
                try:
                    ensure_peer_ssh_access(peer, auth_pass)
                except Exception:
                    pass
            if peer and (cfg.get("peer_hostkey") or "").strip():
                try:
                    _do_sync(peer)
                except Exception:
                    pass
        return True, "keepalived restarted"
    return False, err or out


def _start_session_sync(cfg):
    """Keep existing connections across failover. A missing daemon leaves VRRP running."""
    try:
        from core.session_sync import install_session_sync
        from core.platform import run as platform_run
        iface = cfg.get("interface") or "eth1"
        peer = (cfg.get("peer_ip") or cfg.get("sync_peer") or "").strip()
        ok, out, _ = platform_run(["ip", "-4", "-o", "addr", "show", "dev", iface])
        local_ip = ""
        if ok and out:
            local_ip = out.split()[3].split("/")[0]
        sync_ok, sync_msg = install_session_sync(local_ip, peer, iface)
        database.set_setting("ha_session_sync", "1" if sync_ok else "0")
        database.set_setting("ha_session_sync_msg", sync_msg)
        database.add_log("INFO" if sync_ok else "WARN", details="HA session sync: " + sync_msg)
    except Exception as exc:
        database.set_setting("ha_session_sync", "0")
        database.set_setting("ha_session_sync_msg", str(exc))
        database.add_log("WARN", details="HA session sync: " + str(exc))


def stop_ha():
    """Stop keepalived (removes Virtual IP from this node)."""
    run(["systemctl", "stop", "keepalived"])
    database.add_log("WARN", details="HA keepalived stopped")
    return True, "keepalived stopped"


def is_active_node():
    """True when this box should own VLAN gateway IPs and VPN services.

    HA off → always active. With HA, the node that holds the VIP is active.
    If keepalived is not running yet, fall back to the configured MASTER role.
    """
    cfg = database.get_ha_config() or {}
    if not cfg.get("enabled"):
        return True
    vip = (cfg.get("virtual_ip") or "").strip()
    if IS_LINUX and vip:
        ok, out, _ = run(["ip", "addr", "show"])
        if vip in (out or ""):
            return True
        ok_k, out_k, _ = run(["systemctl", "is-active", "keepalived"])
        if ok_k and (out_k or "").strip() == "active":
            return False
    return (cfg.get("role") or "") == "MASTER"


def ensure_notify_script():
    """Rewrite /etc/keepalived/fguard-notify.sh after OTA so both nodes get VPN activate."""
    if not IS_LINUX:
        return False
    try:
        _write_notify_script()
        return True
    except Exception:
        return False


def _pin_s2s_peer_routes_on_master():
    """Policy-based IPsec needs peer LAN routes with LAN src (main + table 220).

    Without this, unmarked traffic uses WAN src and bypasses xfrm; SSL clients
    steered into empty table 220 blackhole. via default-GW is normal — xfrm encrypts.
    """
    from core import bov_manager

    ok_d, main_def, _ = run(["ip", "route", "show", "default"], timeout=5)
    if not ok_d or not (main_def or "").strip():
        return
    parts = main_def.split()
    via = parts[parts.index("via") + 1] if "via" in parts else None
    dev = parts[parts.index("dev") + 1] if "dev" in parts else None
    if not via or not dev:
        return

    # Prefer stable node LAN IP as src (matches local TS 10.16.0.0/24).
    src = None
    try:
        cfg = database.get_ha_config() or {}
        lan_vip = (cfg.get("virtual_ip") or "").strip().split("/")[0]
        ok, out, _ = run(["ip", "-4", "-o", "addr", "show"], timeout=5)
        for line in (out or "").splitlines():
            # "eth1    inet 10.16.0.1/24 ..."
            if " inet " not in line:
                continue
            ip = line.split(" inet ")[1].split("/")[0].strip()
            if lan_vip and ip == lan_vip:
                continue
            if ip.startswith("10.16.0."):
                src = ip
                break
    except Exception:
        src = None
    if not src:
        src = "10.16.0.1"

    remotes = []
    try:
        for t in database.get_bov_tunnels():
            if not t.get("enabled", 1) or t.get("type") not in ("IKEv2", "IKEv1"):
                continue
            remotes.extend(bov_manager._subnet_list(t.get("remote_subnets")))
    except Exception:
        remotes = ["192.168.0.0/24"]
    if not remotes:
        remotes = ["192.168.0.0/24"]

    for peer in remotes:
        cmd = ["ip", "route", "replace", peer, "via", via, "dev", dev, "src", src, "proto", "static"]
        run(cmd, timeout=5)
        run(cmd + ["table", "220"], timeout=5)


def _stop_s2s_keeper():
    """BACKUP must not re-initiate IPsec after demote."""
    for unit in ("fguard-s2s-keeper.timer", "fguard-s2s-keeper.service",
                 "s2s-keeper.timer", "s2s-keeper.service"):
        try:
            run(["systemctl", "stop", unit], timeout=8)
        except Exception:
            pass


def _peer_lan_via_ha_peer():
    """On BACKUP, steer peer LAN via the HA peer (active MASTER) for local mgmt."""
    try:
        cfg = database.get_ha_config() or {}
        peer = (cfg.get("sync_peer") or cfg.get("peer_ip") or "").strip().split("/")[0]
        if not peer:
            return
        # Detect LAN iface with 10.16.
        ok, out, _ = run(["ip", "-4", "-o", "addr", "show"], timeout=5)
        lan_dev = None
        for line in (out or "").splitlines():
            if "10.16.0." in line and " inet " in line:
                lan_dev = line.split()[0]
                break
        if not lan_dev:
            lan_dev = "eth1"
        for peer_net in ("192.168.0.0/24",):
            run([
                "ip", "route", "replace", peer_net, "via", peer, "dev", lan_dev, "proto", "static",
            ], timeout=5)
            run(["ip", "route", "del", peer_net, "table", "220"], timeout=5)
    except Exception:
        pass


def activate_failover_services():
    """Bring up VLANs and VPNs after this node becomes VRRP MASTER."""
    from core import bov_manager, network_manager, ssl_vpn

    # Failback: if BACKUP held VIP and stamped a newer ha-policy.json, absorb it
    # first (single-file pull, no --delete) so failover edits are not lost.
    try:
        cfg0 = database.get_ha_config() or {}
        if (cfg0.get("role") or "") == "MASTER":
            peer0 = (cfg0.get("sync_peer") or cfg0.get("peer_ip") or "").strip()
            if peer0 and cfg0.get("sync_enabled"):
                absorbed, abs_msg = _absorb_peer_policy_if_newer(peer0)
                if absorbed:
                    _ha_log("INFO", "HA failback absorb: %s" % abs_msg)
    except Exception as exc:
        _ha_log("WARN", "HA failback absorb failed: %s" % exc)

    # 0) Refresh LAN VIP ARP immediately so .26 etc. learn the new master MAC.
    try:
        announce_lan_vip()
    except Exception as exc:
        _ha_log("WARN", "HA MASTER LAN VIP announce failed: %s" % exc)

    # 1) Hold WAN VIP without touching keepalived (reload would demote mid-promote).
    try:
        ok_w, msg_w = ensure_wan_vip_on_active()
        if not ok_w:
            _ha_log("WARN", "HA MASTER WAN VIP: %s" % msg_w)
    except Exception as exc:
        _ha_log("WARN", "HA MASTER WAN VIP ensure failed: %s" % exc)

    # 2) VLAN gateway IPs in RAM only.
    try:
        network_manager.apply_vlans(persist=False)
    except Exception as exc:
        _ha_log("WARN", "HA MASTER VLAN apply failed: %s" % exc)

    # 3) Site-to-site configs, then SSL immediately (do not wait on S2S retries).
    try:
        bov_manager.apply_ipsec_tunnels()
    except Exception as exc:
        _ha_log("WARN", "HA MASTER IPSec apply failed: %s" % exc)

    try:
        bov_manager.restore_tunnels_on_boot()
    except Exception as exc:
        _ha_log("WARN", "HA MASTER tunnel restore failed: %s" % exc)

    def _still_master():
        """Abort long promote work if we already lost the LAN VIP (demoted)."""
        try:
            cfg = database.get_ha_config() or {}
            lan_vip = (cfg.get("virtual_ip") or "").strip().split("/")[0]
            if not lan_vip:
                return True
            ok, out, _ = run(["ip", "-4", "addr", "show"], timeout=5)
            return bool(ok and ("inet %s/" % lan_vip) in (out or ""))
        except Exception:
            return True

    def _bring_tunnels():
        for tunnel in database.get_bov_tunnels():
            if not tunnel.get("enabled", 1):
                continue
            try:
                ok, msg = bov_manager.connect_tunnel(tunnel)
                if not ok:
                    _ha_log(
                        "WARN",
                        "HA MASTER tunnel %s: %s" % (tunnel.get("name"), msg),
                    )
            except Exception as exc:
                _ha_log(
                    "WARN",
                    "HA MASTER tunnel %s failed: %s" % (tunnel.get("name"), exc),
                )

    def _start_ssl():
        try:
            from core.ssl_vpn import is_pki_initialized
            cfg = database.get_ssl_vpn_config() or {}
            has_pki = bool(cfg.get("ca_cert") or cfg.get("server_cert")) or is_pki_initialized()
            # Backup demote sets status=Stopped; enabled=1 (or existing PKI) must still start SSL.
            wants = (
                int(cfg.get("enabled") or 0) == 1
                or (cfg.get("status") or "") == "Running"
                or has_pki
            )
            if wants and has_pki:
                _materialize_ssl_vpn_pki(cfg)
                ssl_vpn.write_auth_script()
                ok, msg = ssl_vpn.refresh_for_wan_vip()
                if not ok:
                    ok, msg = ssl_vpn.start_server()
                if not ssl_vpn.is_server_running():
                    ok, msg = ssl_vpn.start_server()
                if not ok or not ssl_vpn.is_server_running():
                    _ha_log("WARN", "HA MASTER SSL VPN start failed: %s" % msg)
                    return False
                return True
        except Exception as exc:
            _ha_log("WARN", "HA MASTER SSL VPN start failed: %s" % exc)
        return False

    _bring_tunnels()
    try:
        _pin_s2s_peer_routes_on_master()
    except Exception as exc:
        _ha_log("WARN", "HA MASTER S2S route pin failed: %s" % exc)

    # 4) SSL first — users must not wait on S2S DPD retries (was up to ~88s).
    _start_ssl()
    try:
        bov_manager.pin_ipsec_nat_rules()
    except Exception:
        pass
    try:
        ssl_vpn.ensure_ssl_vpn_datapath()
    except Exception as exc:
        _ha_log("WARN", "HA MASTER SSL datapath failed: %s" % exc)

    # S2S retries after SSL is already up. Keep short so notify cannot stall.
    for delay in (2, 3, 5, 8):
        if not _still_master():
            _ha_log("INFO", "HA: abort promote retries — LAN VIP no longer held")
            return
        try:
            ok_sas, sas_out, _ = bov_manager._swanctl(["--list-sas"], timeout=8)
            if ok_sas and "ESTABLISHED" in (sas_out or ""):
                break
        except Exception:
            pass
        time.sleep(delay)
        if not _still_master():
            _ha_log("INFO", "HA: abort promote retries — LAN VIP no longer held")
            return
        try:
            ensure_wan_vip_on_active()
        except Exception:
            pass
        try:
            announce_lan_vip()
        except Exception:
            pass
        _bring_tunnels()
        try:
            _pin_s2s_peer_routes_on_master()
        except Exception:
            pass

    # 5) Firewall/NAT last, then always re-pin SSL/IPsec datapath.
    try:
        from core import rules_engine
        rules_engine.sync_all_rules()
    except Exception as exc:
        _ha_log("WARN", "HA MASTER firewall sync failed: %s" % exc)
    try:
        network_manager.ensure_nat_rules()
    except Exception as exc:
        _ha_log("WARN", "HA MASTER NAT ensure failed: %s" % exc)
    if not ssl_vpn.is_server_running():
        _start_ssl()
    try:
        ssl_vpn.ensure_ssl_vpn_datapath()
    except Exception as exc:
        _ha_log("WARN", "HA MASTER SSL datapath failed: %s" % exc)
    try:
        bov_manager.pin_ipsec_nat_rules()
    except Exception:
        pass
    try:
        _pin_s2s_peer_routes_on_master()
    except Exception:
        pass
    # MASTER-only S2S keeper (BACKUP must not re-initiate peer SA).
    try:
        run(["systemctl", "enable", "--now", "fguard-s2s-keeper.timer"], timeout=10)
    except Exception:
        pass
    _bring_tunnels()
    try:
        announce_lan_vip()
    except Exception as exc:
        _ha_log("WARN", "HA MASTER final LAN VIP announce failed: %s" % exc)

    try:
        tunnels = database.get_bov_tunnels()
        n = len(tunnels)
    except Exception:
        n = -1
    _ha_log("WARN", "HA: became MASTER — VLAN/VPN/NAT activated (%d tunnels)" % n)


def _materialize_ssl_vpn_pki(cfg):
    """Write synced SSL VPN cert blobs to disk so OpenVPN/PKI helpers can find them."""
    from core.ssl_vpn import PKI_DIR
    os.makedirs(PKI_DIR, mode=0o700, exist_ok=True)
    mapping = {
        "ca.crt": cfg.get("ca_cert") or "",
        "server.crt": cfg.get("server_cert") or "",
        "server.key": cfg.get("server_key") or "",
        "dh.pem": cfg.get("dh_params") or "",
        "ta.key": cfg.get("ta_key") or "",
    }
    for name, body in mapping.items():
        if not (body or "").strip():
            continue
        path = os.path.join(PKI_DIR, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(body if body.endswith("\n") else body + "\n")
        mode = 0o600 if name.endswith(".key") else 0o644
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def demote_failover_services(force=False):
    """Standby / FAULT / STOP: drop VPN daemons and VLAN IPs so the active MASTER owns them.

    force=True (keepalived STOP): always tear down VPN even if VIP still lingers
    on the NIC — otherwise the peer keeps the old SA and the new MASTER S2S sticks
    in CONNECTING.
    """
    from core import bov_manager, network_manager, ssl_vpn

    # Boot race: keepalived enters BACKUP(init) then MASTER. A slow BACKUP
    # demote must not kill VPN after we already hold the LAN VIP as MASTER.
    if not force:
        try:
            cfg = database.get_ha_config() or {}
            lan_vip = (cfg.get("virtual_ip") or "").strip().split("/")[0]
            if lan_vip:
                ok, out, _ = run(["ip", "-4", "addr", "show"], timeout=5)
                if ok and ("inet %s/" % lan_vip) in (out or ""):
                    _ha_log("INFO", "HA: skip demote — LAN VIP %s still held" % lan_vip)
                    return
        except Exception:
            pass

    # Snapshot policy before teardown so failback MASTER can absorb failover edits.
    # Writes ha-policy.json only — never deletes anything on peer or local.
    try:
        from core.parity import export_policy, full_policy_enabled
        if full_policy_enabled():
            base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            export_policy(base)
            _ha_log("INFO", "HA: exported policy on demote for failback absorb")
    except Exception as exc:
        _ha_log("WARN", "HA: demote policy export failed: %s" % exc)

    # Drop a WAN VIP we may have force-added on promote; VRRP also clears its own.
    try:
        cfg = database.get_ha_config() or {}
        wan_vip = (cfg.get("wan_virtual_ip") or "").strip()
        wan_iface = _resolve_wan_iface(cfg)
        wan_mask = int(cfg.get("wan_virtual_ip_mask") or 24)
        if wan_vip and wan_iface:
            run([
                "ip", "addr", "del", "%s/%s" % (wan_vip, wan_mask), "dev", wan_iface,
            ], timeout=10)
    except Exception:
        pass

    # Stop answering ARP for the peer node IP once we are no longer active.
    try:
        clear_peer_proxy_arp()
    except Exception:
        pass

    # Kill in-flight promote from a previous MASTER notify — it holds SQLite for
    # minutes (S2S retries) and causes web "database is locked" / DB corruption.
    try:
        run(["pkill", "-f", "activate_failover_services"], timeout=5)
    except Exception:
        pass

    # Stop keeper first so it cannot re-initiate S2S while we tear down.
    _stop_s2s_keeper()

    try:
        ssl_vpn.stop_server()
    except Exception:
        pass

    for tunnel in database.get_bov_tunnels():
        try:
            bov_manager.disconnect_tunnel(tunnel)
        except Exception:
            pass
        # Make sure half-open CONNECTING SAs die too.
        try:
            name = (tunnel.get("name") or "").replace(" ", "_")
            if name:
                bov_manager._swanctl(["--terminate", "--ike", name], timeout=8)
        except Exception:
            pass

    # Belt-and-suspenders: drop any leftover Keratsini SA by name.
    try:
        bov_manager._swanctl(["--terminate", "--ike", "Keratsini"], timeout=8)
    except Exception:
        pass

    try:
        network_manager.release_vlan_addresses()
    except Exception as exc:
        _ha_log("WARN", "HA BACKUP VLAN release failed: %s" % exc)

    # BACKUP reaches Keratsini via active MASTER, not via its own WAN/IPsec.
    try:
        _peer_lan_via_ha_peer()
    except Exception as exc:
        _ha_log("WARN", "HA BACKUP peer-LAN route failed: %s" % exc)

    _ha_log("INFO", "HA: became BACKUP — VLAN/VPN demoted%s" % (" (forced STOP)" if force else ""))


def demote_failover_services_stop():
    """keepalived STOP: tear down VPN even while VIP addresses are still present."""
    demote_failover_services(force=True)


def get_ha_status():
    """Return current HA/VRRP status."""
    status = {
        "keepalived_active": False,
        "current_role": "unknown",
        "virtual_ip_held": False,
        "wan_virtual_ip_held": False,
        "inbound_vpn_ready": False,
        "wan_vip_hint": "",
        "peer_reachable": False,
        "peer_latency_ms": 0,
        "full_policy": database.get_setting("ha_full_policy", "0") == "1",
        "session_sync": database.get_setting("ha_session_sync", "0") == "1",
        "session_sync_msg": database.get_setting("ha_session_sync_msg", "") or "",
        "last_sync_ok": database.get_setting("ha_last_sync_ok", "") == "1",
        "last_sync_at": database.get_setting("ha_last_sync_at", "") or "",
        "last_sync_msg": database.get_setting("ha_last_sync_msg", "") or "",
    }

    if not IS_LINUX:
        return status

    ok, out, _ = run(["systemctl", "is-active", "keepalived"])
    status["keepalived_active"] = ok and out.strip() == "active"

    # Check if we hold the VIP
    cfg = database.get_ha_config()
    vip = cfg.get("virtual_ip", "")
    wan_vip = (cfg.get("wan_virtual_ip") or "").strip()
    ok2, out2, _ = run(["ip", "addr", "show"])
    addrs = out2 or ""
    if vip:
        status["virtual_ip_held"] = vip in addrs
    if wan_vip:
        status["wan_virtual_ip_held"] = wan_vip in addrs
        if status["wan_virtual_ip_held"]:
            status["inbound_vpn_ready"] = True
            status["wan_vip_hint"] = (
                "WAN VIP is on this node — ISP port forward must target %s"
                % wan_vip
            )
        elif status["keepalived_active"] and not keepalived_has_wan_instance():
            status["wan_vip_hint"] = (
                "WAN VIP %s is in the database but keepalived has no AEGIS_HA_WAN "
                "instance. Click Apply / Start HA on this node (Hyper-V: MAC "
                "spoofing on WAN NIC)."
                % wan_vip
            )
        elif status["keepalived_active"]:
            status["wan_vip_hint"] = (
                "WAN VIP is configured but not held here. ISP forward to %s "
                "will drop until this node shows Holding (Hyper-V: enable MAC "
                "address spoofing on the WAN NIC)."
                % wan_vip
            )
        else:
            status["wan_vip_hint"] = (
                "Apply / Start HA so this node can hold WAN VIP %s before "
                "ISP port forwards will deliver VPN packets."
                % wan_vip
            )
    else:
        status["wan_vip_hint"] = (
            "No WAN VIP set. Port-forward to the node WAN IP only works on "
            "this box; failover will not keep the same inbound endpoint."
        )

    # Detect current role from keepalived state
    ok3, state_out, _ = run(["bash", "-c",
        "journalctl -u keepalived -n 20 --no-pager 2>/dev/null | grep -oE 'MASTER|BACKUP|FAULT' | tail -1"])
    if ok3 and state_out.strip():
        status["current_role"] = state_out.strip()
    elif status["virtual_ip_held"] or status["wan_virtual_ip_held"]:
        status["current_role"] = "MASTER"
    else:
        status["current_role"] = cfg.get("role", "unknown")

    ok_ct, out_ct, _ = run(["systemctl", "is-active", "conntrackd"])
    if ok_ct and out_ct.strip() == "active":
        status["session_sync"] = True

    # Ping peer
    peer = cfg.get("peer_ip", "")
    if peer:
        try:
            result = subprocess.run(
                ["ping", "-c", "1", "-W", "2", peer],
                capture_output=True, text=True, timeout=4
            )
            status["peer_reachable"] = result.returncode == 0
            if status["peer_reachable"]:
                for line in result.stdout.splitlines():
                    if "time=" in line:
                        status["peer_latency_ms"] = int(float(line.split("time=")[1].split()[0]))
        except Exception:
            pass

    return status


# ═══════════════════════════════════════════════════════════════════════════════
# Config sync (MASTER → BACKUP)
# ═══════════════════════════════════════════════════════════════════════════════

_sync_thread = None
_sync_running = False


def start_sync():
    """Start background sync. MASTER pushes; BACKUP stamps policy while holding VIP."""
    global _sync_thread, _sync_running
    cfg = database.get_ha_config()
    if not cfg.get("enabled") or not cfg.get("sync_enabled"):
        return
    if not (cfg.get("sync_peer") or cfg.get("peer_ip")):
        return
    if _sync_running:
        return
    _sync_running = True
    _sync_thread = threading.Thread(target=_sync_loop, daemon=True)
    _sync_thread.start()


def stop_sync():
    global _sync_running
    _sync_running = False


def sync_now():
    """Perform immediate config sync to peer. MASTER only."""
    cfg = database.get_ha_config()
    if (cfg.get("role") or "") != "MASTER":
        return False, "Only the MASTER node pushes policy to the peer"
    peer = (cfg.get("sync_peer") or cfg.get("peer_ip") or "").strip()
    if not peer:
        return False, "No sync peer configured"
    return _do_sync(peer)


def parse_host_key(text):
    """Accept 'ssh-ed25519 AAAA...' or a full ssh-keyscan line."""
    parts = (text or "").strip().split()
    if len(parts) >= 3 and parts[1] in HOST_KEY_TYPES:
        parts = parts[1:3]
    if len(parts) != 2 or parts[0] not in HOST_KEY_TYPES:
        raise ValueError("Peer host key must be one line: ssh-ed25519 AAAA...")
    keytype, blob = parts
    try:
        raw = base64.b64decode(blob, validate=True)
    except Exception as exc:
        raise ValueError("Peer host key is not valid base64") from exc
    if len(raw) < 16:
        raise ValueError("Peer host key is too short")
    return keytype, blob


def fetch_peer_host_key(peer_ip):
    """Read the peer SSH host key with ssh-keyscan. No manual paste needed."""
    peer = (peer_ip or "").strip()
    try:
        ipaddress.ip_address(peer)
    except ValueError as exc:
        raise ValueError("HA peer must be an IP address") from exc
    if not IS_LINUX:
        raise ValueError("Peer host key discovery requires Linux")
    ok, out, err = run(
        ["ssh-keyscan", "-t", "ed25519", "-T", "5", peer],
        timeout=15,
    )
    text = (out or "").strip()
    if not ok or not text:
        detail = (err or out or "no response").strip()
        raise ValueError(
            "Could not read the peer SSH host key from %s. Is SSH up on the backup? (%s)"
            % (peer, detail[:160])
        )
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        keytype, blob = parse_host_key(line)
        return "%s %s" % (keytype, blob)
    raise ValueError("Peer at %s did not return an ssh-ed25519 host key" % peer)


def ensure_peer_host_key(peer_ip, host_key=""):
    """Use a pasted key when present, otherwise discover it from the peer IP."""
    key = (host_key or "").strip()
    if key:
        return " ".join(parse_host_key(key))
    return fetch_peer_host_key(peer_ip)


def parse_ssh_pubkey(text):
    """Accept one OpenSSH public key line (optionally with a trailing comment)."""
    parts = (text or "").strip().split()
    if len(parts) < 2 or parts[0] not in HOST_KEY_TYPES:
        raise ValueError("SSH public key must look like: ssh-ed25519 AAAA...")
    keytype, blob = parts[0], parts[1]
    try:
        raw = base64.b64decode(blob, validate=True)
    except Exception as exc:
        raise ValueError("SSH public key is not valid base64") from exc
    if len(raw) < 16:
        raise ValueError("SSH public key is too short")
    comment = " ".join(parts[2:]).strip() or HA_TRUST_MARKER
    return "%s %s %s" % (keytype, blob, comment)


def auth_pass_matches(presented, expected):
    presented = (presented or "").strip()
    expected = (expected or "").strip()
    if not presented or not expected:
        return False
    if expected == DEFAULT_VRRP_PASSWORD:
        return False
    return hmac.compare_digest(presented, expected)


def ensure_local_ssh_identity():
    """Create /root/.ssh/id_ed25519 when missing and return the public key line."""
    if not IS_LINUX:
        raise ValueError("SSH identity setup requires Linux")
    os.makedirs(SSH_DIR, mode=0o700, exist_ok=True)
    try:
        os.chmod(SSH_DIR, 0o700)
    except OSError:
        pass
    if not os.path.isfile(SSH_KEY_PATH) or not os.path.isfile(SSH_PUB_PATH):
        ok, _, err = run(
            [
                "ssh-keygen", "-t", "ed25519", "-N", "",
                "-f", SSH_KEY_PATH, "-C", HA_TRUST_MARKER, "-q",
            ],
            timeout=30,
        )
        if not ok:
            raise ValueError("Could not create the HA SSH key (%s)" % ((err or "ssh-keygen failed")[:160]))
    with open(SSH_PUB_PATH, "r", encoding="utf-8") as handle:
        return parse_ssh_pubkey(handle.read())


def _rewrite_permit_root_login(path):
    """Force PermitRootLogin prohibit-password in one sshd config file."""
    if not os.path.isfile(path):
        return False
    with open(path, "r", encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    updated = []
    found = False
    changed = False
    for line in lines:
        raw = line.strip()
        active = raw[1:].strip() if raw.startswith("#") else raw
        if active.lower().startswith("permitrootlogin"):
            found = True
            if raw.startswith("#") or (
                "prohibit-password" not in active.lower()
                and "without-password" not in active.lower()
            ):
                updated.append("PermitRootLogin prohibit-password")
                changed = True
            else:
                updated.append("PermitRootLogin prohibit-password")
                if line.strip() != "PermitRootLogin prohibit-password":
                    changed = True
        else:
            updated.append(line)
    if not found and os.path.basename(path) == "sshd_config":
        updated.append("PermitRootLogin prohibit-password")
        changed = True
    if changed:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(updated) + "\n")
    return changed


def ensure_root_key_login():
    """Allow root SSH with keys only. OpenSSH uses the FIRST PermitRootLogin."""
    if not IS_LINUX:
        return False
    conf = "/etc/ssh/sshd_config"
    drop_in_dir = "/etc/ssh/sshd_config.d"
    drop_in = os.path.join(drop_in_dir, "00-fguard-ha.conf")
    changed = False
    try:
        os.makedirs(drop_in_dir, exist_ok=True)
        if _rewrite_permit_root_login(conf):
            changed = True
        if os.path.isdir(drop_in_dir):
            for name in sorted(os.listdir(drop_in_dir)):
                if not name.endswith(".conf"):
                    continue
                if _rewrite_permit_root_login(os.path.join(drop_in_dir, name)):
                    changed = True
        desired = "PermitRootLogin prohibit-password\n"
        current = ""
        if os.path.isfile(drop_in):
            with open(drop_in, "r", encoding="utf-8") as handle:
                current = handle.read()
        if current != desired:
            with open(drop_in, "w", encoding="utf-8") as handle:
                handle.write(desired)
            changed = True
        for stale in ("99-fguard-ha.conf", "zz-fguard-ha.conf"):
            stale_path = os.path.join(drop_in_dir, stale)
            if os.path.isfile(stale_path):
                try:
                    os.remove(stale_path)
                    changed = True
                except OSError:
                    pass
        if changed:
            run(["sshd", "-t"], timeout=10)
            run(["systemctl", "restart", "ssh"], timeout=20)
            run(["systemctl", "restart", "sshd"], timeout=20)
    except Exception:
        return False
    return changed


def install_authorized_pubkey(pubkey):
    """Append a peer public key to root authorized_keys when it is new."""
    line = parse_ssh_pubkey(pubkey)
    blob = line.split()[1]
    os.makedirs(SSH_DIR, mode=0o700, exist_ok=True)
    try:
        os.chmod(SSH_DIR, 0o700)
    except OSError:
        pass
    existing = ""
    if os.path.isfile(AUTHORIZED_KEYS):
        with open(AUTHORIZED_KEYS, "r", encoding="utf-8") as handle:
            existing = handle.read()
    for raw in existing.splitlines():
        parts = raw.strip().split()
        if len(parts) >= 2 and parts[1] == blob:
            ensure_root_key_login()
            return False, "SSH trust already installed"
    with open(AUTHORIZED_KEYS, "a", encoding="utf-8") as handle:
        if existing and not existing.endswith("\n"):
            handle.write("\n")
        handle.write(line + "\n")
    try:
        os.chmod(AUTHORIZED_KEYS, 0o600)
    except OSError:
        pass
    # Ownership must be root for sshd to accept the file.
    try:
        os.chown(SSH_DIR, 0, 0)
        os.chown(AUTHORIZED_KEYS, 0, 0)
    except OSError:
        pass
    ensure_root_key_login()
    return True, "SSH trust installed"


def accept_peer_trust(auth_pass, pubkey):
    """Backup side: install the master's public key when the VRRP password matches."""
    cfg = database.get_ha_config() or {}
    expected = (cfg.get("auth_pass") or "").strip()
    if not auth_pass_matches(auth_pass, expected):
        raise ValueError(
            "HA auth password does not match this node. Save the same Auth Password on both nodes first."
        )
    # Open root key login BEFORE writing authorized_keys / restarting sshd.
    ensure_root_key_login()
    _, message = install_authorized_pubkey(pubkey)
    # install_authorized_pubkey also calls ensure_root_key_login; wait until sshd listens again.
    for _ in range(10):
        ok, _, _ = run(["bash", "-lc", "ss -lnt | grep -q ':22 '"], timeout=5)
        if ok:
            break
        time.sleep(0.5)
    return message


def _peer_web_port():
    try:
        return int(database.get_setting("web_ui_port", "8080") or "8080")
    except (TypeError, ValueError):
        return 8080


def _ssl_no_verify():
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def push_peer_trust(peer_ip, auth_pass, pubkey=None, timeout=12):
    """Ask the peer web UI to install this node's SSH public key."""
    peer = (peer_ip or "").strip()
    try:
        ipaddress.ip_address(peer)
    except ValueError as exc:
        raise ValueError("HA peer must be an IP address") from exc
    password = (auth_pass or "").strip()
    if not password or password == DEFAULT_VRRP_PASSWORD:
        raise ValueError("Set a shared Auth Password on both nodes before SSH trust can be automatic")
    key = parse_ssh_pubkey(pubkey or ensure_local_ssh_identity())
    port = _peer_web_port()
    payload = json.dumps({"auth_pass": password, "pubkey": key}).encode("utf-8")
    errors = []
    for scheme in ("https", "http"):
        url = "%s://%s:%s/api/ha/trust" % (scheme, peer, port)
        request = urllib.request.Request(
            url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "FGUARD-HA",
            },
            method="POST",
        )
        try:
            kwargs = {"timeout": timeout}
            if scheme == "https":
                kwargs["context"] = _ssl_no_verify()
            with urllib.request.urlopen(request, **kwargs) as response:
                body = response.read().decode("utf-8", errors="replace")
            try:
                data = json.loads(body) if body else {}
            except json.JSONDecodeError:
                data = {}
            return True, (data.get("message") or "SSH trust installed on peer")
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", errors="replace")
            except Exception:
                detail = str(exc)
            try:
                parsed = json.loads(detail)
                detail = parsed.get("detail") or parsed.get("message") or detail
            except Exception:
                pass
            errors.append("%s (%s)" % (scheme, (detail or str(exc))[:160]))
            if exc.code in (400, 401, 403):
                break
        except Exception as exc:
            errors.append("%s (%s)" % (scheme, str(exc)[:160]))
    raise ValueError(
        "Could not install SSH trust on %s. Update both nodes first and use the same Auth Password. %s"
        % (peer, "; ".join(errors)[:200])
    )


def peer_ssh_probe(peer_ip, timeout=8):
    """Return (ok, detail) for BatchMode SSH to the peer."""
    peer = (peer_ip or "").strip()
    try:
        ipaddress.ip_address(peer)
    except ValueError:
        return False, "HA peer must be an IP address"
    command = [
        "ssh",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "UserKnownHostsFile=%s" % KNOWN_HOSTS,
        "-o", "CheckHostIP=yes",
        "-o", "ConnectTimeout=5",
        "-o", "BatchMode=yes",
        "-o", "IdentityFile=%s" % SSH_KEY_PATH,
        "-o", "IdentitiesOnly=yes",
        "root@%s" % peer,
        "true",
    ]
    ok, out, err = run(command, timeout=timeout)
    detail = (err or out or "").strip()
    return bool(ok), detail


def peer_ssh_ready(peer_ip, timeout=8):
    """True when BatchMode SSH to the peer already works."""
    ok, _ = peer_ssh_probe(peer_ip, timeout=timeout)
    return ok


def wait_peer_ssh_ready(peer_ip, attempts=8, delay_sec=1.5):
    """Retry SSH after the peer reloads sshd while accepting trust."""
    last = ""
    for _ in range(max(1, int(attempts))):
        ok, detail = peer_ssh_probe(peer_ip)
        if ok:
            return True, ""
        last = detail
        time.sleep(delay_sec)
    return False, last


def ensure_peer_ssh_access(peer_ip, auth_pass="", host_key=""):
    """Discover the peer host key and install SSH login trust. MASTER only."""
    cfg = database.get_ha_config() or {}
    if (cfg.get("role") or "") != "MASTER":
        raise ValueError("Only the MASTER node sets up SSH trust to the backup")
    peer = (peer_ip or "").strip()
    key = ensure_peer_host_key(peer, host_key)
    write_known_hosts(peer, key)
    ensure_local_ssh_identity()
    ensure_root_key_login()
    ok, _ = wait_peer_ssh_ready(peer, attempts=2, delay_sec=0.5)
    if ok:
        return key, "SSH trust already works"
    _, message = push_peer_trust(peer, auth_pass)
    # Backup rewrites sshd and restarts ssh while answering /api/ha/trust.
    ok, detail = wait_peer_ssh_ready(peer, attempts=10, delay_sec=1.5)
    if not ok:
        hint = detail[:180] if detail else "no SSH error detail"
        raise ValueError(
            "Peer accepted the SSH key but login still failed on %s (%s). "
            "Update the BACKUP to 1.0.78+, confirm sshd -T | grep permitrootlogin "
            "is prohibit-password, then Save again."
            % (peer, hint)
        )
    return key, message


def known_hosts_line(host, host_key):
    peer = (host or "").strip()
    try:
        ipaddress.ip_address(peer)
    except ValueError as exc:
        raise ValueError("HA peer must be an IP address") from exc
    keytype, blob = parse_host_key(host_key)
    return "%s %s %s\n" % (peer, keytype, blob)


def rsync_rsh(known_hosts=KNOWN_HOSTS):
    """ssh command rsync runs. Host keys are checked against a pinned file."""
    return (
        "ssh -o StrictHostKeyChecking=yes "
        "-o UserKnownHostsFile=%s "
        "-o CheckHostIP=yes -o ConnectTimeout=5 -o BatchMode=yes "
        "-o IdentityFile=%s -o IdentitiesOnly=yes"
        % (known_hosts, SSH_KEY_PATH)
    )


def write_known_hosts(peer_ip, host_key, path=None):
    path = path or KNOWN_HOSTS
    line = known_hosts_line(peer_ip, host_key)
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "w") as handle:
        handle.write(line)
    return line


def _absorb_peer_policy_if_newer(peer_ip):
    """Pull only ha-policy.json from peer; import when peer stamp is newer.

    Never uses --delete. Never wipes trees. Skips files without exported_at.
    """
    if not IS_LINUX:
        return False, "Sync requires Linux"
    from core.parity import POLICY_NAME, full_policy_enabled, import_policy_for_failback
    if not full_policy_enabled():
        return False, "full policy off"
    try:
        ipaddress.ip_address((peer_ip or "").strip())
    except ValueError:
        return False, "HA peer must be an IP address"
    cfg = database.get_ha_config() or {}
    host_key = (cfg.get("peer_hostkey") or "").strip()
    auth_pass = (cfg.get("auth_pass") or "").strip()
    try:
        host_key, _ = ensure_peer_ssh_access(peer_ip, auth_pass, host_key)
        if host_key != (cfg.get("peer_hostkey") or "").strip():
            database.save_ha_config(peer_hostkey=host_key)
    except ValueError as exc:
        return False, str(exc)
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    remote_path = "%s/%s" % (base.rstrip("/"), POLICY_NAME)
    tmp = "/tmp/fguard-ha-policy-from-peer.json"
    remote = "root@%s:%s" % (peer_ip.strip(), remote_path)
    command = ["rsync", "-az", "-e", rsync_rsh(), remote, tmp]
    ok, _, err = run(command, timeout=30)
    if not ok:
        return False, (err or "peer policy pull failed").strip()[:200]
    if not import_policy_for_failback(tmp):
        return False, "peer policy not newer or invalid"
    try:
        from core import rules_engine, network_manager
        rules_engine.sync_all_rules()
        network_manager.ensure_nat_rules()
    except Exception as exc:
        return True, "absorbed peer policy (reload warn: %s)" % exc
    database.add_log("INFO", details="HA failback absorbed newer policy from %s" % peer_ip)
    return True, "absorbed newer policy from %s" % peer_ip


def _stamp_active_backup_policy(peer_ip):
    """While BACKUP holds VIP, export ha-policy.json so failback can absorb it.

    Optionally pushes only that one file to the peer (no --delete, no tree wipe).
    """
    if not IS_LINUX:
        return False, "Sync requires Linux"
    from core.parity import POLICY_NAME, export_policy, full_policy_enabled
    if not full_policy_enabled():
        return False, "full policy off"
    if not is_active_node():
        return False, "backup not active"
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = export_policy(base)
    peer = (peer_ip or "").strip()
    if not peer:
        return True, "exported local policy stamp"
    cfg = database.get_ha_config() or {}
    host_key = (cfg.get("peer_hostkey") or "").strip()
    auth_pass = (cfg.get("auth_pass") or "").strip()
    try:
        ensure_peer_ssh_access(peer, auth_pass, host_key)
    except ValueError:
        return True, "exported local policy stamp (peer unreachable)"
    remote = "root@%s:%s/%s" % (peer, base.rstrip("/"), POLICY_NAME)
    command = ["rsync", "-az", "-e", rsync_rsh(), path, remote]
    ok, _, err = run(command, timeout=30)
    if ok:
        return True, "stamped and pushed ha-policy.json to %s" % peer
    return True, "exported local policy stamp (%s)" % (err or "push skipped").strip()[:120]


def _do_sync(peer_ip):
    """Rsync FGUARD config and database to the peer.

    Copies the directory this process is running from. Live boxes use
    /opt/aegisguard. --delete is not used, so a peer is never wiped.
    The peer SSH host key must already be saved. Sync refuses any other key.
    On failback, absorbs a newer peer ha-policy.json before pushing.
    """
    if not IS_LINUX:
        return False, "Sync requires Linux"
    cfg = database.get_ha_config()
    if (cfg.get("role") or "") != "MASTER":
        return False, "Only the MASTER node pushes policy to the peer"
    try:
        ipaddress.ip_address((peer_ip or "").strip())
    except ValueError:
        return False, "HA peer must be an IP address"
    host_key = (cfg.get("peer_hostkey") or "").strip()
    auth_pass = (cfg.get("auth_pass") or "").strip()
    try:
        host_key, _ = ensure_peer_ssh_access(peer_ip, auth_pass, host_key)
        if host_key != (cfg.get("peer_hostkey") or "").strip():
            database.save_ha_config(peer_hostkey=host_key)
    except ValueError as exc:
        _record_sync(False, str(exc))
        return False, str(exc)
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    from core.parity import export_policy, full_policy_enabled, rsync_excludes
    full_policy = full_policy_enabled()
    absorb_note = ""
    if full_policy:
        try:
            absorbed, abs_msg = _absorb_peer_policy_if_newer(peer_ip)
            if absorbed:
                absorb_note = "; failback absorb: %s" % abs_msg
                _ha_log("INFO", "HA sync failback absorb: %s" % abs_msg)
        except Exception as exc:
            _ha_log("WARN", "HA sync failback absorb skipped: %s" % exc)
        export_policy(base)
    if not base.endswith("/"):
        base += "/"
    remote = "root@%s:%s" % (peer_ip.strip(), base)
    command = ["rsync", "-az"]
    for name in rsync_excludes(full_policy):
        command.append("--exclude=%s" % name)
    command += ["-e", rsync_rsh(), base, remote]
    ok, _, err = run(command, timeout=60)

    if ok:
        reload_ok, _, reload_err = run(ssh_reload_command(peer_ip), timeout=30)
        message = "Synced policy to %s" % peer_ip
        if full_policy:
            message = "Synced full policy clone to %s" % peer_ip
        message += absorb_note
        if not reload_ok and reload_err:
            message += " (peer reload: %s)" % reload_err.strip()[:120]
        _record_sync(True, message)
        database.add_log("INFO", details="HA sync completed to %s" % peer_ip)
        return True, message
    _record_sync(False, err or "sync failed")
    return False, err


def _record_sync(ok, message):
    database.set_setting("ha_last_sync_ok", "1" if ok else "0")
    database.set_setting("ha_last_sync_at", datetime.now().isoformat(timespec="seconds"))
    database.set_setting("ha_last_sync_msg", (message or "")[:240])


def ssh_reload_command(peer_ip):
    """Ask the backup to import ha-policy.json and reload the live unit."""
    remote = (
        "ROOT=/opt/fguard; "
        "[ -d /opt/aegisguard ] && [ ! -d /opt/fguard ] && ROOT=/opt/aegisguard; "
        "cd \"$ROOT\" && "
        "python3 -c \"from core.parity import import_policy_on_backup; "
        "from core import rules_engine, network_manager; "
        "from core import ha_manager; "
        "ok=import_policy_on_backup(); "
        "(rules_engine.sync_all_rules(), network_manager.ensure_nat_rules(), "
        "ha_manager.reload_keepalived_config()) if ok else None\"; "
        "true  # do not restart peer web — was causing backup 502 every sync"
    )
    return [
        "ssh",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "UserKnownHostsFile=%s" % KNOWN_HOSTS,
        "-o", "CheckHostIP=yes",
        "-o", "ConnectTimeout=5",
        "-o", "BatchMode=yes",
        "-o", "IdentityFile=%s" % SSH_KEY_PATH,
        "-o", "IdentitiesOnly=yes",
        "root@%s" % peer_ip.strip(),
        remote,
    ]


def _sync_loop():
    while _sync_running:
        cfg = database.get_ha_config()
        interval = cfg.get("sync_interval", 30)
        peer = (cfg.get("sync_peer") or cfg.get("peer_ip") or "").strip()
        role = (cfg.get("role") or "").strip()
        if peer and cfg.get("sync_enabled"):
            try:
                if role == "MASTER":
                    _do_sync(peer)
                elif role == "BACKUP" and is_active_node():
                    _stamp_active_backup_policy(peer)
            except Exception:
                pass
        time.sleep(interval)
