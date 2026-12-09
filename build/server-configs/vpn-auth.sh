#!/bin/bash
# FGUARD SSL VPN auth script
# Called by OpenVPN via-file: $1 = temp file with username/password
PY=/usr/bin/python3
[ -x /opt/aegisguard/venv/bin/python ] && PY=/opt/aegisguard/venv/bin/python
[ -x /opt/fguard/venv/bin/python ] && PY=/opt/fguard/venv/bin/python
exec "$PY" /etc/fguard/vpn_auth_check.py "$1"
