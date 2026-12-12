# Installation (Windows + Linux)

Requires Python 3.10+.

```bash
git clone https://github.com/Gawandegopal/ThreatGuard-AI.git
cd ThreatGuard-AI
python -m venv .venv
# Windows:  .venv\Scripts\activate
# Linux/macOS:  source .venv/bin/activate
pip install -r requirements.txt
python main.py version
```

Optional integrations:
```bash
pip install yara-python        # enables rules/*.yar scanning
cp .env.example .env           # then set VIRUSTOTAL_API_KEY etc. (never commit .env)
```

ClamAV is optional and external: install `clamav`/`clamav-daemon` (Linux) or
ClamWin (Windows), ensure `clamscan` is on PATH, then pass `--clamav` to `scan file`.
ThreatGuard never executes scanned files either way.
