import pytest
from threatguard.scanners.video_scanner import scan_video


@pytest.mark.skip(reason="Video scanner is v1.1+ roadmap; not part of v1.0 (URL+Email+File)")
def test_video_placeholder():
    scan_video("x.mp4")
