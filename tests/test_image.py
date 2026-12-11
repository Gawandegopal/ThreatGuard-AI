import pytest
from threatguard.scanners.image_scanner import scan_image


@pytest.mark.skip(reason="Image scanner is v1.1 roadmap; not part of v1.0 (URL+Email+File)")
def test_image_placeholder():
    scan_image("x.jpg")
