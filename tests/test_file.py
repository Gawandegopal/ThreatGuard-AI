import zipfile
from threatguard.scanners.file_scanner import scan_file

FAKE_PDF = b"%PDF-1.4\n1 0 obj<</Type/Catalog/OpenAction<</S/JavaScript/JS(app.alert('x'))>>>>endobj\n%%EOF\n"


def test_pdf_active_content_flagged(tmp_path):
    p = tmp_path / "invoice.pdf"; p.write_bytes(FAKE_PDF)
    r = scan_file(p)
    assert any("PDF active-content" in f.title for f in r["result"].findings)
    assert r["details"]["hashes"]["sha256"]


def test_extension_signature_mismatch(tmp_path):
    p = tmp_path / "photo.jpg"; p.write_bytes(FAKE_PDF)  # PDF bytes, .jpg name
    r = scan_file(p)
    assert any("mismatch" in f.title.lower() for f in r["result"].findings)


def test_zip_with_executable_flagged(tmp_path):
    p = tmp_path / "bundle.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("setup.exe", b"MZ fake")
        z.writestr("readme.txt", "hello")
    r = scan_file(p)
    assert any("executable" in f.title.lower() for f in r["result"].findings)


def test_docx_with_macro_flagged(tmp_path):
    p = tmp_path / "evil.docm"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("[Content_Types].xml", "<x/>")
        z.writestr("word/vbaProject.bin", b"VBA")
    r = scan_file(p)
    assert any("macro" in f.title.lower() for f in r["result"].findings)


def test_plain_text_low(tmp_path):
    p = tmp_path / "notes.txt"; p.write_text("Quarterly meeting notes. Action items attached.\n", encoding="utf-8")
    r = scan_file(p)
    assert r["result"].score < 30


def test_double_extension(tmp_path):
    p = tmp_path / "invoice.pdf.exe"; p.write_bytes(b"MZ" + b"\x00" * 64)
    r = scan_file(p)
    assert any("Double extension" in f.title for f in r["result"].findings)
