"""HTTPS inspection the way a FortiGate policy does it.

Only internet destinations are decrypted. Private networks, site-to-site,
and the exemption list keep the real certificate. If decryption cannot
start, the connection is passed through instead of being cut.
"""
import argparse
import ipaddress
import os
import re
import select
import socket
import struct
import threading

from core.platform import run
from core.traffic_security import DNS_KEEP, PRIVATE_NETS, TLS_DIR

LEAF_DIR = os.path.join(TLS_DIR, "leaves")
_SAFE_NAME = re.compile(r"[^a-z0-9.-]")
_leaf_lock = threading.Lock()


def dest_is_private(ip):
    """True for LAN, VPN, and carrier ranges. Those policies have no SSL profile."""
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return True
    if addr.version != 4:
        return True
    if any(addr in ipaddress.ip_network(net) for net in PRIVATE_NETS):
        return True
    return addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified


def name_exempt(host, suffixes=None):
    """Suffix match, same rule as a FortiGate SSL exemption."""
    host = str(host or "").strip().lower().rstrip(".")
    if not host:
        return True
    for item in suffixes if suffixes is not None else DNS_KEEP:
        item = str(item or "").strip().lower().rstrip(".")
        if not item:
            continue
        if host == item or host.endswith("." + item):
            return True
    return False


def should_inspect(dest_ip, sni, suffixes=None):
    """Decrypt only public internet names that are not exempt."""
    if dest_is_private(dest_ip):
        return False
    if name_exempt(sni, suffixes):
        return False
    return True


def parse_sni(data):
    """Return the TLS ClientHello server name, or '' when there isn't one."""
    try:
        blob = bytes(data or b"")
        if len(blob) < 5 or blob[0] != 22:
            return ""
        record_len = struct.unpack("!H", blob[3:5])[0]
        body = blob[5:5 + record_len]
        if len(body) < 4 or body[0] != 1:
            return ""
        hello = body[4:]
        if len(hello) < 35:
            return ""
        pos = 34
        session_len = hello[pos]
        pos += 1 + session_len
        if pos + 2 > len(hello):
            return ""
        cipher_len = struct.unpack("!H", hello[pos:pos + 2])[0]
        pos += 2 + cipher_len
        if pos + 1 > len(hello):
            return ""
        comp_len = hello[pos]
        pos += 1 + comp_len
        if pos + 2 > len(hello):
            return ""
        ext_len = struct.unpack("!H", hello[pos:pos + 2])[0]
        pos += 2
        end = min(len(hello), pos + ext_len)
        while pos + 4 <= end:
            ext_type, size = struct.unpack("!HH", hello[pos:pos + 4])
            pos += 4
            payload = hello[pos:pos + size]
            pos += size
            if ext_type != 0 or len(payload) < 5:
                continue
            name_len = struct.unpack("!H", payload[3:5])[0]
            name = payload[5:5 + name_len]
            return name.decode("ascii", errors="ignore").strip().lower().rstrip(".")
    except Exception:
        return ""
    return ""


def _leaf_paths(hostname):
    safe = _SAFE_NAME.sub("_", str(hostname or "").lower())[:180] or "site"
    folder = os.path.join(LEAF_DIR, safe)
    return folder, os.path.join(folder, "cert.pem"), os.path.join(folder, "key.pem")


def ensure_leaf(ca_key, ca_cert, hostname):
    """A leaf the browser will accept: the name is in the SAN, signed by our CA."""
    folder, cert_path, key_path = _leaf_paths(hostname)
    with _leaf_lock:
        if os.path.isfile(cert_path) and os.path.isfile(key_path):
            return cert_path, key_path
        os.makedirs(folder, exist_ok=True)
        csr = os.path.join(folder, "req.csr")
        ext = os.path.join(folder, "san.cnf")
        name = str(hostname).strip().lower().rstrip(".")
        with open(ext, "w", encoding="utf-8") as handle:
            handle.write("subjectAltName=DNS:%s\n" % name)
        ok, _, err = run([
            "openssl", "req", "-new", "-nodes", "-newkey", "rsa:2048",
            "-keyout", key_path, "-out", csr, "-subj", "/CN=%s" % name,
        ], timeout=30)
        if not ok:
            raise OSError(err or "could not create a leaf key")
        ok, _, err = run([
            "openssl", "x509", "-req", "-in", csr,
            "-CA", ca_cert, "-CAkey", ca_key, "-CAcreateserial",
            "-out", cert_path, "-days", "30", "-extfile", ext,
        ], timeout=30)
        if not ok:
            raise OSError(err or "could not sign a leaf")
        os.chmod(key_path, 0o600)
        return cert_path, key_path


def original_destination(sock):
    """Address the client actually wanted, before the firewall redirected it."""
    data = sock.getsockopt(socket.SOL_IP, 80, 16)
    port, raw_ip = struct.unpack_from("!2xH4s", data)
    return socket.inet_ntoa(raw_ip), port


def _relay(left, right):
    pair = [left, right]
    try:
        while True:
            ready, _, _ = select.select(pair, [], [], 60)
            if not ready:
                return
            for source in ready:
                target = right if source is left else left
                chunk = source.recv(16384)
                if not chunk:
                    return
                target.sendall(chunk)
    except Exception:
        return
    finally:
        for item in pair:
            try:
                item.close()
            except Exception:
                pass


def _passthrough(client, dest):
    remote = socket.create_connection(dest, timeout=10)
    remote.settimeout(None)
    client.settimeout(None)
    _relay(client, remote)


def _prepare_inspect(dest, sni, ca_key, ca_cert):
    """Talk to the real server and sign a leaf before touching the client bytes."""
    import ssl
    raw = socket.create_connection(dest, timeout=10)
    upstream_ctx = ssl.create_default_context()
    upstream = upstream_ctx.wrap_socket(raw, server_hostname=sni)
    cert_path, key_path = ensure_leaf(ca_key, ca_cert, sni)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    server_ctx.load_cert_chain(cert_path, key_path)
    try:
        server_ctx.set_alpn_protocols(["http/1.1"])
    except Exception:
        pass
    return upstream, server_ctx


def handle_client(client, ca_key, ca_cert):
    """One redirected connection. Failure before decryption falls through."""
    try:
        dest = original_destination(client)
    except Exception:
        client.close()
        return
    try:
        client.settimeout(8)
        peeked = client.recv(16384, socket.MSG_PEEK)
        sni = parse_sni(peeked)
        if not should_inspect(dest[0], sni):
            _passthrough(client, dest)
            return
        try:
            upstream, server_ctx = _prepare_inspect(dest, sni, ca_key, ca_cert)
        except Exception:
            _passthrough(client, dest)
            return
        wrapped = server_ctx.wrap_socket(client, server_side=True)
        upstream.settimeout(None)
        wrapped.settimeout(None)
        _relay(wrapped, upstream)
    except Exception:
        try:
            client.close()
        except Exception:
            pass


def serve(port, ca_key, ca_cert):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", int(port)))
    listener.listen(256)
    while True:
        client, _addr = listener.accept()
        threading.Thread(
            target=handle_client, args=(client, ca_key, ca_cert), daemon=True,
        ).start()


def main(argv=None):
    parser = argparse.ArgumentParser(description="FGUARD HTTPS inspection")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--ca-key", required=True)
    parser.add_argument("--ca-cert", required=True)
    args = parser.parse_args(argv)
    serve(args.port, args.ca_key, args.ca_cert)


if __name__ == "__main__":
    main()
