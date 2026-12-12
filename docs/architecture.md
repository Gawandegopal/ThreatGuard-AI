# ThreatGuard AI — Architecture (v1.0)

```
main.py -> threatguard/cli.py (Typer + Rich)
              |
   scanners/  |  url_scanner | email_scanner | file_scanner | folder_scanner
              |  (image/video: v1.1 stubs that say so honestly)
   analyzers/ |  domain | header | metadata | hash | yara | qr (v1.1) | anomaly (z-score)
   ml/        |  feature_extractor (single source of truth) | train_model | predictor
   intelligence/ reputation.py (VirusTotal / URLhaus / Google Safe Browsing, read-only)
   core/      |  risk_engine | database (SQLite) | report_generator (txt/json/csv/pdf) | logger
   utils/     |  validators (SSRF/private-IP/path guards) | file_utils (hashes/magic/entropy) | helpers
```

## Safety model
- **Static analysis only.** Submitted files are never executed, opened by other
  applications, or uploaded anywhere. VirusTotal lookups use URL/hash IDs only.
- **No automatic browsing.** Default URL scan makes no HTTP request to the target:
  DNS resolution + a time-boxed TLS handshake on public hosts only.
  `--check-redirects` opts into a limited HEAD walk with per-hop SSRF re-checks.
- **SSRF protection:** hosts resolving to private/loopback/link-local/reserved
  addresses are blocked from network checks unless `TG_ALLOW_PRIVATE_IPS=1`.
- **Limits:** 50 MB default file cap (`TG_MAX_FILE_MB`), archive entry/size/ratio/depth caps.
- **Honesty:** missing API keys / missing YARA / missing ML model / unresolved DNS are
  reported as `unavailable`/`unknown` — never folded into "safe". ML probability is
  shown separately from the evidence-weighted risk score.

## Risk scoring
Findings carry explicit weights; total = capped sum (0–100).
LOW 0–29 · MEDIUM 30–59 · HIGH 60–79 · CRITICAL 80–100 (env-configurable).
`UNKNOWN` (no checks ran) is distinct from LOW.

## Roadmap
- **v1.1** Image scanner (EXIF/metadata, QR decode, OCR → URL scanner) and
  Video scanner (FFprobe metadata, keyframe QR/OCR via OpenCV/FFmpeg).
- **v1.2** Larger licensed URL/email datasets, calibration, HTML-form analysis.
