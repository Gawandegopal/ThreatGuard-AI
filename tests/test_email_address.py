from threatguard.scanners.email_scanner import scan_email_bytes
from threatguard.scanners.imap_scanner import looks_like_email, scan_address_only, suggest_imap_server

RAW = b"""From: PayPal Support <support@paypal-secure-verify.xyz>
To: victim@example.com
Reply-To: attacker@evil-mail.example
Subject: URGENT verify your account
Content-Type: text/plain; charset=utf-8

Verify your account immediately: http://paypal-secure-login.verify-account.xyz/confirm
"""


def test_looks_like_email_and_provider_detection():
    assert looks_like_email("you@gmail.com")
    assert not looks_like_email("report.pdf")
    assert suggest_imap_server("you@gmail.com") == "imap.gmail.com"
    assert suggest_imap_server("you@outlook.com") == "imap-mail.outlook.com"
    assert suggest_imap_server("you@some-random-domain.example") is None


def test_scan_email_bytes_complete():
    r = scan_email_bytes(RAW, online=False, use_ml=False)
    assert r["result"].score >= 30
    assert r["details"]["embedded_urls"]


def test_address_only_invalid_is_unknown():
    r = scan_address_only("not-an-email")
    assert r["result"].level == "UNKNOWN"
    assert r["details"]["mode"] == "address-only"


def test_address_only_disposable_domain(monkeypatch):
    # DNS checks would need network; force them unavailable for a hermetic test.
    import threatguard.scanners.imap_scanner as m
    monkeypatch.setattr(m, "_dns_checks", lambda d: {"mx": [], "spf": None, "dmarc": None, "status": "unavailable"})
    r = scan_address_only("victim@mailinator.com")
    assert any("Disposable" in f.title for f in r["result"].findings)
    assert r["details"]["mode"] == "address-only"  # never presented as a mailbox scan


def test_cli_email_address_only():
    from typer.testing import CliRunner
    from threatguard.cli import app
    result = CliRunner().invoke(app, ["scan", "email-address", "not-an-email", "--address-only", "--json"])
    assert result.exit_code == 0, result.output
    assert "UNKNOWN" in result.output
