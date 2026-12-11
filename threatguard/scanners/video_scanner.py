"""Video scanner - roadmap v1.1/v1.2. Not part of v1.0 (URL + Email + File).

Deliberately raises a clear message instead of returning a fake 'clean' verdict.
Planned: container/metadata via FFprobe, keyframe extraction, QR/OCR per frame (see docs/architecture.md)."""
from __future__ import annotations

def scan_video(path) -> dict:
    raise NotImplementedError(
        "Video scanning is not included in ThreatGuard AI v1.0 (URL + Email + File). "
        "It is planned for v1.1+ (FFmpeg/OpenCV keyframes, QR/OCR). Use `scan file` for basic signature/hash checks.")
