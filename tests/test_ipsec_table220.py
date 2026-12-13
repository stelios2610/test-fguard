from pathlib import Path


def test_fix_ipsec_table220_routes_is_wired():
    text = Path("core/bov_manager.py").read_text(encoding="utf-8")
    assert "def fix_ipsec_table220_routes" in text
    assert "table\", \"220\"" in text or 'table", "220"' in text
    assert "fix_ipsec_table220_routes()" in text
    # Called from NAT pin + WG preference paths
    assert text.count("fix_ipsec_table220_routes()") >= 2
