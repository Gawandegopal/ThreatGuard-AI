"""QR analysis is part of the image/video modules (roadmap v1.1).

v1.0 does not scan QR codes and does not pretend to. This module is kept so the
v1.1 image/video scanners plug into the same interface."""
from __future__ import annotations
from pathlib import Path

def analyze_qr(path: Path) -> dict:
    return {"status": "unavailable", "reason": "QR decoding arrives with image/video scanners in v1.1; not run in v1.0.", "codes": []}
