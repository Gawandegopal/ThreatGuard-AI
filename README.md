# 🛡️ ThreatGuard AI

**AI-Powered Multi-Format Cybersecurity Threat Detection Toolkit** — a terminal-first
Python CLI for defensive analysis of URLs, emails, and files using lexical/static
heuristics, signature checks, machine learning, and optional reputation services.

> **v1.0 scope: URL + Email + File scanners** (+ folder batch scanning, ML training,
> SQLite history, TXT/JSON/CSV/PDF reports).
> Image & Video scanners are on the **v1.1 roadmap** — the CLI says so plainly instead
> of pretending. See [docs/architecture.md](docs/architecture.md).

![version](https://img.shields.io/badge/version-1.0.0-blue) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![license](https://img.shields.io/badge/license-MIT-green)

## Quick start

```bash
git clone https://github.com/Gawandegopal/ThreatGuard-AI.git
cd ThreatGuard-AI
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python main.py version
python main.py scan url "https://example.com"
python samples/make_samples.py
python main.py scan email samples/phishing.eml
python main.py scan file samples/fake_invoice.pdf
python main.py train --dataset datasets/sample_urls.csv   # optional ML model
```

## Commands

| Command | Description |
|---|---|
| `python main.py scan url <url> [--check-redirects] [--no-online] [--no-ml] [--json] [--quiet]` | URL lexical/DNS/SSL analysis + optional ML & reputation. **No HTTP fetch by default.** |
| `python main.py scan email <file.eml> [--online] [--deep]` | Headers + SPF/DKIM/DMARC-as-presented, phishing language, embedded URLs, attachment risk |
| `python main.py scan email you@gmail.com` / `scan email-address you@gmail.com [--limit 5] [--from X] [--subject Y]` | **Direct address:** logs in via IMAPS (app-password prompted or `TG_IMAP_PASSWORD`), fetches recent mail, completely scans each email incl. attachments. `--address-only` = no-login address/DNS check only (labelled as such) |
| `python main.py scan file <file> [--clamav]` | Static malware analysis: hashes, magic vs extension, macros, PDF active content, archive bombs, YARA |
| `python main.py scan folder <dir> [-r]` | Batch-scan a folder (score = worst file) |
| `python main.py scan image/video <file>` | v1.1 roadmap stub (exits with explanation) |
| `python main.py history` | Recent scans (SQLite) |
| `python main.py report --scan-id N --format txt\|json\|csv\|pdf` | Export a stored scan report |
| `python main.py train --dataset <csv>` | Train/compare LR, Decision Tree, Random Forest, Gradient Boosting; prints real test metrics |
| `python main.py version` | Version + module/integration status |

## What it detects
- **URLs:** IP hosts, punycode, shorteners, brand impersonation, suspicious TLDs/keywords,
  `@` tricks, non-standard ports, long/deep URLs, TLS/DNS signals, redirect chains (opt-in).
- **Z-score anomaly detection** (`analyzers/anomaly_analyzer.py`): upper-tail outliers vs benign
  baselines for URL length/host entropy/digits/subdomains, file head entropy, email subject
  length/link count — reported as `method=anomaly` with exact z-scores (separate from ML).
- **Emails:** Reply-To spoofing, failed/missing SPF·DKIM·DMARC (as presented in-file),
  urgency/phishing phrases, link-text≠href tricks, dangerous/double-extension attachments.
- **Files:** extension↔magic mismatch, high entropy, suspicious strings, macro projects,
  PDF JavaScript/actions, executables inside archives, archive-bomb heuristics, PE/ELF hints,
  optional YARA + ClamAV.

## Safety & honesty (by design)
- **Static analysis only — files are never executed** and never uploaded to external
  services without your explicit configuration; VirusTotal uses hash/URL-ID lookups only.
- SSRF guards (private/reserved IPs blocked), network timeouts, size/archive limits.
- Risk score ≠ ML probability (shown separately). `UNKNOWN`/`unavailable` ≠ safe.
- Model metrics are computed on your dataset's held-out split — the bundled
  `datasets/sample_urls.csv` is a tiny smoke-test sample, **not** a benchmark.

## Optional integrations
Copy `.env.example` → `.env` and set `VIRUSTOTAL_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`,
`URLHAUS_AUTH_KEY`. Install ClamAV (`clamscan`) and/or `pip install yara-python` +
drop rules in `rules/` for those checks. Everything local works without any of them.
Full guide: [docs/installation.md](docs/installation.md) · [docs/usage.md](docs/usage.md)

## Project layout
`threatguard/` → `cli, config` · `scanners/` (url/email/file/folder/image/video) ·
`analyzers/` (domain/header/metadata/hash/yara/qr) · `ml/` (features/train/predict) ·
`intelligence/` (reputation) · `core/` (risk engine, SQLite DB, reports, logger) ·
`utils/` (validators, file utils). Plus `tests/`, `docs/`, `datasets/`, `models/`, `rules/`, `samples/`.

## Tests
```bash
pip install pytest
pytest -q
```

## Legal / ethics
For defensive cybersecurity education and research on systems you own or are
authorized to test. Do not scan third-party data without permission. MIT licensed
(see [LICENSE](LICENSE)).
