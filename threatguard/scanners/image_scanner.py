"""Image scanner - roadmap v1.1. Not part of v1.0 (URL + Email + File).

Deliberately raises a clear message instead of returning a fake 'clean' verdict.
v1.1 plan: signature/EXIF/metadata, QR decoding, OCR text -> URL scanner (see docs/architecture.md)."""
from __future__ import annotations
from ..config import settings
from ..core.risk_engine import Finding, RiskEngine


def scan_image(path) -> dict:
    raise NotImplementedError(
        "Image scanning is not included in ThreatGuard AI v1.0 (URL + Email + File). "
        "It is planned for v1.1 (EXIF/QR/OCR). Use `scan file` for basic signature/hash checks on the image file.")
