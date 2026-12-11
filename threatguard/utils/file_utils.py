"""File helpers: streaming hashes, magic-byte signatures, entropy. Files are NEVER executed."""
from __future__ import annotations
import hashlib, math, mimetypes, re
from pathlib import Path

# magic prefix -> (detected type label, mime)
MAGIC = [
    (b"%PDF-", ("PDF", "application/pdf")),
    (b"PK\x03\x04", ("ZIP / Office Open XML", "application/zip")),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", ("OLE Compound (legacy Office)", "application/vnd.ms-office")),
    (b"MZ", ("PE executable/DLL (MZ)", "application/x-dosexec")),
    (b"\x7fELF", ("ELF executable", "application/x-executable")),
    (b"\xff\xd8\xff", ("JPEG image", "image/jpeg")),
    (b"\x89PNG\r\n\x1a\n", ("PNG image", "image/png")),
    (b"GIF8", ("GIF image", "image/gif")),
    (b"BM", ("BMP image (check ext)", "image/bmp")),
    (b"RIFF", ("RIFF (WEBP/AVI/WAV - check subtype bytes)", "application/octet-stream")),
    (b"Rar!\x1a\x07", ("RAR archive", "application/vnd.rar")),
    (b"7z\xbc\xaf\x27\x1c", ("7z archive", "application/x-7z-compressed")),
    (b"\x1f\x8b", ("GZIP", "application/gzip")),
    (b"\x25\x21PS-Adobe", ("PostScript", "application/postscript")),
    (b"#!/", ("Script (shebang)", "text/x-script")),
]

EXT_EXPECTED = {
    ".pdf": "PDF", ".zip": "ZIP / Office Open XML", ".docx": "ZIP / Office Open XML",
    ".xlsx": "ZIP / Office Open XML", ".pptx": "ZIP / Office Open XML",
    ".doc": "OLE Compound (legacy Office)", ".xls": "OLE Compound (legacy Office)",
    ".ppt": "OLE Compound (legacy Office)", ".exe": "PE executable/DLL (MZ)",
    ".dll": "PE executable/DLL (MZ)", ".so": "ELF executable", ".elf": "ELF executable",
    ".jpg": "JPEG image", ".jpeg": "JPEG image", ".png": "PNG image", ".gif": "GIF image",
    ".rar": "RAR archive", ".7z": "7z archive", ".gz": "GZIP",
}

def read_head(path: Path, n: int = 512) -> bytes:
    with open(path, "rb") as f:
        return f.read(n)

def detect_signature(path: Path) -> tuple[str, str]:
    head = read_head(path, 16)
    for magic, label in MAGIC:
        if head.startswith(magic):
            # RIFF subtype refinement
            if label[0].startswith("RIFF"):
                full = read_head(path, 16)
                sub = full[8:12]
                if sub == b"WEBP":
                    return "WEBP image", "image/webp"
                if sub == b"AVI ":
                    return "AVI video", "video/x-msvideo"
                if sub == b"WAVE":
                    return "WAV audio", "audio/wav"
            return label
    if head.startswith(b"#!/"):
        return "Script (shebang)", "text/x-script"
    guessed = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
    # pure text heuristic
    try:
        head.decode("utf-8")
        if b"\x00" not in head:
            return "Text (guessed)", guessed if guessed.startswith("text") else "text/plain"
    except UnicodeDecodeError:
        pass
    return "Unknown/binary", guessed

def hashes(path: Path) -> dict:
    h256, h1, h5 = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 512)
            if not chunk:
                break
            h256.update(chunk); h1.update(chunk); h5.update(chunk)
    return {"sha256": h256.hexdigest(), "sha1": h1.hexdigest(), "md5": h5.hexdigest()}

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data); ent = 0.0
    for c in counts:
        if c:
            p = c / n; ent -= p * math.log2(p)
    return round(ent, 3)

def extract_strings(path: Path, min_len: int = 6, limit: int = 20000, max_bytes: int = 20 * 1024 * 1024) -> list[str]:
    data = Path(path).read_bytes()[:max_bytes]
    out = re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)
    return [s.decode("ascii", "ignore") for s in out[:limit]]

def double_extension(name: str) -> bool:
    parts = Path(name).name.split(".")
    return len(parts) >= 3 and parts[-2].lower() in {
        "pdf","doc","docx","xls","xlsx","ppt","pptx","jpg","jpeg","png","gif","zip",
        "txt","exe","dll","mp3","mp4"} and parts[-1].lower() not in {"",}
