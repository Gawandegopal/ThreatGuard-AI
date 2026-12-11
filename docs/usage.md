# Usage

```bash
python main.py                                   # banner/help
python main.py scan url "https://example.com"
python main.py scan url "http://paypal-secure-login.verify-account.xyz/confirm" --no-online
python main.py scan url "https://bit.ly/abc" --check-redirects   # opt-in redirect walk
python samples/make_samples.py                   # harmless demo files (see samples/)
python main.py scan email samples/phishing.eml
# Directly by email address (complete mailbox scan via IMAPS):
python main.py scan email you@gmail.com                  # prompts for app-password
python main.py scan email-address you@gmail.com --limit 10 --from bank
python main.py scan email-address you@outlook.com --imap-server imap-mail.outlook.com
$env:TG_IMAP_PASSWORD = "<app-password>"                  # or --password-env MY_PWD
python main.py scan email-address you@gmail.com --json
python main.py scan email someone@gmail.com --address-only   # no login: address/MX/SPF/DMARC check only
python main.py scan file samples/fake_invoice.pdf
python main.py scan file suspicious.zip --clamav # if ClamAV installed
python main.py scan folder ./downloads           # add --recursive for subfolders
python main.py scan url "https://example.com" --json   # machine-readable
python main.py scan url "https://example.com" --quiet  # one-line
python main.py history
python main.py report --scan-id 1 --format pdf   # txt|json|csv|pdf
python main.py train --dataset datasets/sample_urls.csv
python main.py version
python main.py scan image photo.jpg              # v1.1 roadmap (explains, exit 3)
pytest                                           # test suite
```

## Reading results
- **Score 0–100** is evidence-weighted (see `threatguard/core/risk_engine.py`), *not* an ML probability.
- Each finding is labelled `signature | heuristic | ml_model | external | info`.
- `UNKNOWN` means checks could not run (missing file, oversize, invalid URL) — **not safe**.
- External services that are unconfigured show `unavailable` in the details; local checks still run.

## Environment variables
See `.env.example`: `VIRUSTOTAL_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`,
`URLHAUS_AUTH_KEY`, `TG_MAX_FILE_MB`, `TG_THRESHOLD_MEDIUM/HIGH/CRITICAL`, `TG_ALLOW_PRIVATE_IPS`.
