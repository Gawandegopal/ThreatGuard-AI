from threatguard.scanners.email_scanner import scan_email

PHISH = """From: PayPal Support <support@paypal-secure-verify.xyz>
To: victim@example.com
Reply-To: attacker@evil-mail.example
Subject: URGENT: Your account will be closed - verify your account now
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=paypal-secure-verify.xyz; dmarc=fail
Content-Type: text/plain; charset=utf-8

Dear customer, verify your account immediately. Confirm your password at:
http://paypal-secure-login.verify-account.xyz/confirm?user=victim
"""

BENIGN = """From: Team <team@example.com>
To: alice@example.com
Subject: Meeting notes
Content-Type: text/plain; charset=utf-8

Hi Alice, notes from today are in the shared drive. See you tomorrow.
"""


def _write(tmp_path, name, text):
    p = tmp_path / name; p.write_text(text, encoding="utf-8"); return p


def test_phishing_email_flagged(tmp_path):
    r = scan_email(_write(tmp_path, "p.eml", PHISH), online=False, use_ml=False)
    titles = " ".join(f.title for f in r["result"].findings)
    assert "Reply-To" in titles
    assert "Phishing phrases" in titles
    assert r["result"].score >= 30


def test_benign_email_low(tmp_path):
    r = scan_email(_write(tmp_path, "b.eml", BENIGN), online=False, use_ml=False)
    assert r["result"].score < 30
    assert r["details"]["attachments"] == []


def test_missing_file_unknown(tmp_path):
    r = scan_email(tmp_path / "nope.eml")
    assert r["result"].level == "UNKNOWN"
