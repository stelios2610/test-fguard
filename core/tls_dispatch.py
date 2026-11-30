"""HTTPS inspection the way a FortiGate policy does it.

Only internet destinations are decrypted. Private networks, site-to-site,
and a name we actually read on the exemption list keep the real certificate.
An inspected site is shown our certificate. It is not passed through.
"""
import argparse
import ipaddress
import os
import re
import select
import socket
import struct
import threading
import time

from core.platform import run
from core.traffic_security import DNS_KEEP, PRIVATE_NETS, TLS_DIR

LEAF_DIR = os.path.join(TLS_DIR, "leaves")
BLOCK_NAMES = "/etc/fguard/tls-block-names.txt"
OUR_ADDRESSES = "/etc/fguard/tls-our-addresses.txt"
BYPASS_CLIENTS = "/etc/fguard/service-bypass.txt"
_block_cache = (-1.0, frozenset())
_local_cache = (-1.0, frozenset())
_bypass_cache = (-1.0, ())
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


def name_blocked(host, names):
    """True when the name, or a name above it, is on the block list."""
    host = str(host or "").strip().lower().rstrip(".")
    if not host:
        return False
    names = set(names or [])
    parts = host.split(".")
    for index in range(len(parts) - 1):
        if ".".join(parts[index:]) in names:
            return True
    return host in names


def block_names():
    """Blocked names. The file is reread when the web blocker changes it."""
    global _block_cache
    try:
        mtime = os.path.getmtime(BLOCK_NAMES)
    except OSError:
        return frozenset()
    if _block_cache[0] == mtime:
        return _block_cache[1]
    found = set()
    try:
        with open(BLOCK_NAMES, encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                name = line.strip().lower().rstrip(".")
                if name and not name.startswith("#"):
                    found.add(name)
    except OSError:
        found = set()
    _block_cache = (mtime, frozenset(found))
    return _block_cache[1]


def our_addresses():
    """Firewall addresses. A blocked name is sent here so the certificate can be shown."""
    global _local_cache
    try:
        mtime = os.path.getmtime(OUR_ADDRESSES)
    except OSError:
        return frozenset()
    if _local_cache[0] == mtime:
        return _local_cache[1]
    found = set()
    try:
        with open(OUR_ADDRESSES, encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                item = line.strip()
                if item and not item.startswith("#"):
                    found.add(item)
    except OSError:
        found = set()
    _local_cache = (mtime, frozenset(found))
    return _local_cache[1]


def bypass_clients():
    """Devices a firewall rule left out of Web Filter. Reread when the file changes."""
    global _bypass_cache
    try:
        mtime = os.path.getmtime(BYPASS_CLIENTS)
    except OSError:
        return ()
    if _bypass_cache[0] == mtime:
        return _bypass_cache[1]
    found = []
    try:
        with open(BYPASS_CLIENTS, encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                item = line.strip()
                if item and not item.startswith("#"):
                    found.append(item)
    except OSError:
        found = []
    _bypass_cache = (mtime, tuple(found))
    return _bypass_cache[1]


def client_exempt(ip, networks):
    """True when this source was named by an exception rule."""
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    for item in networks or []:
        try:
            if "/" in str(item):
                if addr in ipaddress.ip_network(item, strict=False):
                    return True
            elif addr == ipaddress.ip_address(item):
                return True
        except ValueError:
            continue
    return False


def should_inspect(dest_ip, sni, suffixes=None, blocked=None, local=None):
    """Replace the certificate on public HTTPS, the way a FortiGate policy does.

    An exempt name keeps the real certificate. A private server does too.
    A blocked name is still inspected: the browser sees our certificate,
    and the real site is not opened.
    """
    host = str(sni or "").strip().lower().rstrip(".")
    if host and name_exempt(host, suffixes):
        return False
    addresses = our_addresses() if local is None else local
    if str(dest_ip or "") in set(addresses or []):
        return True
    if dest_is_private(dest_ip):
        return False
    return True


def certificate_name(sni):
    """Name to put on the certificate we show the browser."""
    host = str(sni or "").strip().lower().rstrip(".")
    if host and _SAFE_NAME.sub("", host) == host and "." in host:
        return host
    return "inspect.invalid"


def client_hello_ready(data):
    """True once the buffered bytes contain a whole ClientHello, or are not TLS.

    A browser's hello is often larger than one packet. Deciding on the first
    packet misses the server name and the real certificate is let through.
    """
    blob = bytes(data or b"")
    if len(blob) < 5:
        return False
    if blob[0] != 22:
        return True
    offset = 0
    handshake = b""
    while offset + 5 <= len(blob):
        if blob[offset] != 22:
            return True
        record_len = struct.unpack("!H", blob[offset + 3:offset + 5])[0]
        if record_len > 18432:
            return True
        end = offset + 5 + record_len
        if end > len(blob):
            return False
        handshake += blob[offset + 5:end]
        offset = end
        if len(handshake) < 4 or handshake[0] != 1:
            return True
        hello_len = int.from_bytes(handshake[1:4], "big")
        if len(handshake) >= 4 + hello_len:
            return True
    return False


def _handshake_bytes(data):
    """Join TLS records so the server name is visible when the hello is split."""
    blob = bytes(data or b"")
    if len(blob) < 5 or blob[0] != 22:
        return b""
    offset = 0
    handshake = b""
    while offset + 5 <= len(blob) and blob[offset] == 22:
        record_len = struct.unpack("!H", blob[offset + 3:offset + 5])[0]
        end = offset + 5 + record_len
        if end > len(blob):
            handshake += blob[offset + 5:]
            break
        handshake += blob[offset + 5:end]
        offset = end
        if len(handshake) >= 4 and handshake[0] == 1:
            hello_len = int.from_bytes(handshake[1:4], "big")
            if len(handshake) >= 4 + hello_len:
                break
    return handshake


def parse_sni(data):
    """Return the TLS ClientHello server name, or '' when there isn't one."""
    try:
        body = _handshake_bytes(data)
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


MAX_SCAN_BYTES = 20 * 1024 * 1024
_FILE_TYPES = {
    "application/octet-stream",
    "application/zip",
    "application/x-zip-compressed",
    "application/x-msdownload",
    "application/x-dosexec",
    "application/pdf",
    "application/vnd.ms-cab-compressed",
    "application/java-archive",
    "application/x-executable",
    "application/vnd.android.package-archive",
    "application/x-msi",
    "application/vnd.microsoft.portable-executable",
}


def response_is_file(header):
    """True when the response is a download ClamAV should see before the browser does."""
    text = bytes(header or b"").decode("iso-8859-1", errors="replace")
    lowered = text.lower()
    for line in lowered.split("\r\n"):
        if line.startswith("content-disposition:") and "attachment" in line:
            return True
        if line.startswith("content-type:"):
            kind = line.split(":", 1)[1].split(";", 1)[0].strip()
            if kind in _FILE_TYPES:
                return True
    return False


def content_length_of(header):
    text = bytes(header or b"").decode("iso-8859-1", errors="replace")
    for line in text.split("\r\n"):
        if line.lower().startswith("content-length:"):
            try:
                return max(0, int(line.split(":", 1)[1].strip()))
            except ValueError:
                return None
    return None


def transfer_is_chunked(header):
    text = bytes(header or b"").decode("iso-8859-1", errors="replace").lower()
    for line in text.split("\r\n"):
        if line.startswith("transfer-encoding:") and "chunked" in line:
            return True
    return False


def chunked_raw_end(data):
    """Byte offset just past a complete chunked body, or None."""
    blob = bytes(data or b"")
    pos = 0
    while True:
        end = blob.find(b"\r\n", pos)
        if end < 0:
            return None
        size_text = blob[pos:end].split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            return None
        pos = end + 2
        if size == 0:
            trailer = blob.find(b"\r\n", pos)
            if trailer < 0:
                return None
            return trailer + 2
        if pos + size + 2 > len(blob):
            return None
        pos += size + 2


def header_with_length(header, length):
    """Replace a chunked header with a length the browser can read after we buffer the file."""
    lines = []
    for line in bytes(header or b"").split(b"\r\n"):
        low = line.lower()
        if low.startswith(b"transfer-encoding:") or low.startswith(b"content-length:"):
            continue
        if line:
            lines.append(line)
    lines.append(b"Content-Length: %d" % int(length))
    return b"\r\n".join(lines)


def decode_chunked(data):
    """Return the decoded body once every chunk has arrived, or None."""
    blob = bytes(data or b"")
    body = b""
    pos = 0
    while True:
        end = blob.find(b"\r\n", pos)
        if end < 0:
            return None
        size_text = blob[pos:end].split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            return None
        pos = end + 2
        if size == 0:
            return body
        if pos + size + 2 > len(blob):
            return None
        body += blob[pos:pos + size]
        pos += size + 2


def read_http_body(header, first, read_more, limit=MAX_SCAN_BYTES):
    """Collect one response body. Raise OverflowError when it is too large to hold."""
    length = content_length_of(header)
    if length is not None:
        if length > limit:
            raise OverflowError
        buf = bytearray(first or b"")
        while len(buf) < length:
            chunk = read_more()
            if not chunk:
                break
            buf += chunk
        return bytes(buf[:length]), bytes(buf[length:])
    if transfer_is_chunked(header):
        buf = bytearray(first or b"")
        while True:
            if len(buf) > limit + 64:
                raise OverflowError
            body = decode_chunked(buf)
            if body is not None:
                if len(body) > limit:
                    raise OverflowError
                return body, b""
            chunk = read_more()
            if not chunk:
                return bytes(buf), b""
            buf += chunk
    buf = bytearray(first or b"")
    while len(buf) <= limit:
        chunk = read_more()
        if not chunk:
            return bytes(buf), b""
        buf += chunk
    raise OverflowError


def file_block_response(threat):
    """Page shown instead of a downloaded file ClamAV rejected."""
    safe = (
        str(threat or "malware")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    body = (
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Blocked</title></head>"
        "<body><h1>Το αρχείο κόπηκε από το antivirus.</h1><p>%s</p></body></html>"
        % safe
    ).encode("utf-8")
    header = (
        "HTTP/1.1 403 Forbidden\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n\r\n" % len(body)
    ).encode("ascii")
    return header + body


def scan_download(body):
    """Empty when ClamAV is absent or the file is clean. A threat name blocks it."""
    try:
        from core.gateway_av import is_clamav_available, scan_bytes
        if not is_clamav_available():
            return ""
        clean, threat = scan_bytes(body or b"", "download.bin")
        return "" if clean else (threat or "malware")
    except Exception:
        return ""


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


def peek_client_hello(client, timeout=3.0):
    """Block until the ClientHello has arrived, without consuming it."""
    deadline = time.monotonic() + timeout
    data = b""
    client.setblocking(False)
    try:
        while True:
            try:
                chunk = client.recv(65535, socket.MSG_PEEK)
            except (BlockingIOError, socket.timeout):
                chunk = b""
            if chunk:
                data = chunk
            if client_hello_ready(data):
                return data
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return data
            select.select([client], [], [], min(0.2, remaining))
    finally:
        client.setblocking(True)


def _passthrough(client, dest):
    remote = socket.create_connection(dest, timeout=10)
    remote.settimeout(None)
    client.settimeout(None)
    _relay(client, remote)


def _server_context(ca_key, ca_cert, hostname):
    """Certificate context shown to the browser. Built before the client handshake."""
    import ssl
    cert_path, key_path = ensure_leaf(ca_key, ca_cert, hostname)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    server_ctx.load_cert_chain(cert_path, key_path)
    try:
        server_ctx.set_alpn_protocols(["http/1.1"])
    except Exception:
        pass
    return server_ctx


def _open_upstream(dest, hostname):
    """Connect to the real site. Its certificate is not what the client is judging."""
    import ssl
    raw = socket.create_connection(dest, timeout=10)
    upstream_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    upstream_ctx.check_hostname = False
    upstream_ctx.verify_mode = ssl.CERT_NONE
    try:
        upstream_ctx.set_alpn_protocols(["http/1.1"])
    except Exception:
        pass
    return upstream_ctx.wrap_socket(raw, server_hostname=hostname or None)


def block_response(host):
    """Page shown after the firewall certificate, when the web filter cut the name."""
    safe = (
        str(host or "this site")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    body = (
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Blocked</title></head>"
        "<body><h1>Αυτή η σελίδα έχει κοπεί από το firewall.</h1><p>%s</p></body></html>"
        % safe
    ).encode("utf-8")
    header = (
        "HTTP/1.1 403 Forbidden\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n\r\n" % len(body)
    ).encode("ascii")
    return header + body


def _send_block_page(wrapped, host):
    """Answer the browser once it has accepted the firewall certificate."""
    try:
        wrapped.settimeout(5)
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 8192:
            chunk = wrapped.recv(2048)
            if not chunk:
                break
            data += chunk
        wrapped.sendall(block_response(host))
    except Exception:
        pass
    try:
        wrapped.close()
    except Exception:
        pass


def _copy_bytes(source, target):
    try:
        while True:
            chunk = source.recv(16384)
            if not chunk:
                break
            target.sendall(chunk)
    except Exception:
        return


def _relay_scanned(client, upstream, scanner):
    """Forward the page, and hold a download until ClamAV has seen it."""
    threading.Thread(target=_copy_bytes, args=(client, upstream), daemon=True).start()
    try:
        pending = b""
        while True:
            while b"\r\n\r\n" not in pending:
                chunk = upstream.recv(16384)
                if not chunk:
                    if pending:
                        client.sendall(pending)
                    return
                pending += chunk
                if len(pending) > 1024 * 1024 and b"\r\n\r\n" not in pending:
                    client.sendall(pending)
                    _copy_bytes(upstream, client)
                    return
            header, rest = pending.split(b"\r\n\r\n", 1)
            if not response_is_file(header):
                client.sendall(header + b"\r\n\r\n")
                length = content_length_of(header)
                if length is None and not transfer_is_chunked(header):
                    if rest:
                        client.sendall(rest)
                    _copy_bytes(upstream, client)
                    return
                if length is not None:
                    buf = bytearray(rest)
                    while len(buf) < length:
                        chunk = upstream.recv(16384)
                        if not chunk:
                            break
                        buf += chunk
                    client.sendall(buf[:length])
                    pending = bytes(buf[length:])
                    continue
                raw = bytearray(rest)
                end = chunked_raw_end(raw)
                while end is None:
                    chunk = upstream.recv(16384)
                    if not chunk:
                        client.sendall(raw)
                        return
                    raw += chunk
                    end = chunked_raw_end(raw)
                client.sendall(raw[:end])
                pending = bytes(raw[end:])
                continue
            try:
                body, pending = read_http_body(header, rest, lambda: upstream.recv(16384))
            except OverflowError:
                client.sendall(header + b"\r\n\r\n" + rest)
                _copy_bytes(upstream, client)
                return
            threat = ""
            try:
                threat = scanner(body) if scanner else ""
            except Exception:
                threat = ""
            if threat:
                client.sendall(file_block_response(threat))
                return
            outgoing = header_with_length(header, len(body)) if transfer_is_chunked(header) else header
            client.sendall(outgoing + b"\r\n\r\n" + body)
    except Exception:
        return


def handle_client(client, ca_key, ca_cert, scan_downloads=False, scanner=None):
    """One redirected connection. An inspected site never falls back to the real certificate."""
    try:
        dest = original_destination(client)
    except Exception:
        client.close()
        return
    try:
        peeked = peek_client_hello(client)
        sni = parse_sni(peeked)
        if not should_inspect(dest[0], sni):
            _passthrough(client, dest)
            return
        hostname = certificate_name(sni)
        try:
            server_ctx = _server_context(ca_key, ca_cert, hostname)
            wrapped = server_ctx.wrap_socket(client, server_side=True)
        except Exception:
            try:
                client.close()
            except Exception:
                pass
            return
        peer = ""
        try:
            peer = client.getpeername()[0]
        except Exception:
            peer = ""
        if name_blocked(sni, block_names()) and not client_exempt(peer, bypass_clients()):
            _send_block_page(wrapped, hostname)
            return
        try:
            upstream = _open_upstream(dest, hostname)
        except Exception:
            try:
                wrapped.close()
            except Exception:
                pass
            return
        upstream.settimeout(None)
        wrapped.settimeout(None)
        if scan_downloads:
            _relay_scanned(wrapped, upstream, scanner or scan_download)
        else:
            _relay(wrapped, upstream)
    except Exception:
        try:
            client.close()
        except Exception:
            pass


def serve(port, ca_key, ca_cert, scan_downloads=False):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", int(port)))
    listener.listen(256)
    while True:
        client, _addr = listener.accept()
        threading.Thread(
            target=handle_client,
            args=(client, ca_key, ca_cert, scan_downloads),
            daemon=True,
        ).start()


def main(argv=None):
    parser = argparse.ArgumentParser(description="FGUARD HTTPS inspection")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--ca-key", required=True)
    parser.add_argument("--ca-cert", required=True)
    parser.add_argument("--scan-downloads", action="store_true")
    args = parser.parse_args(argv)
    serve(args.port, args.ca_key, args.ca_cert, scan_downloads=args.scan_downloads)


if __name__ == "__main__":
    main()
