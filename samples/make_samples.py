"""Generate harmless sample files for manual testing (no real malware).

Run:  python samples/make_samples.py
Creates:
  samples/phishing.eml      - spoofed sender + phishing URL + urgent subject
  samples/benign.eml        - plain benign email
  samples/eicar_test.txt    - file containing only the standard EICAR *test string*
                              (the published AV test string; not malware, may be
                              flagged/deleted by real antivirus software)
  samples/fake_invoice.pdf  - minimal PDF containing a /JavaScript marker for
                              static-detection demos (not a real exploit)
"""
from pathlib import Path
HERE = Path(__file__).parent

PHISH = """From: PayPal Support <support@paypal-secure-verify.xyz>
To: victim@example.com
Reply-To: attacker@evil-mail.example
Subject: URGENT: Your account will be closed - verify your account now
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=paypal-secure-verify.xyz; dmarc=fail
Content-Type: text/plain; charset=utf-8

Dear customer,

We detected unusual sign-in activity. Verify your account immediately or your
account will be closed. Confirm your password at:
http://paypal-secure-login.verify-account.xyz/confirm?user=victim
"""
BENIGN = """From: Team <team@example.com>
To: alice@example.com
Subject: Meeting notes
Content-Type: text/plain; charset=utf-8

Hi Alice,

Notes from today's meeting are attached to the shared drive.
See you tomorrow.
"""
EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
FAKE_PDF = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R/OpenAction<</S/JavaScript/JS(app.alert('demo'))>>>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n"

if __name__ == "__main__":
    (HERE / "phishing.eml").write_text(PHISH, encoding="utf-8")
    (HERE / "benign.eml").write_text(BENIGN, encoding="utf-8")
    (HERE / "eicar_test.txt").write_text(EICAR, encoding="ascii")
    (HERE / "fake_invoice.pdf").write_bytes(FAKE_PDF)
    print("samples written to", HERE)
