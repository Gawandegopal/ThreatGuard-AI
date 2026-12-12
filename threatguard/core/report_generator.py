"""Report generation: TXT / JSON / CSV / PDF (built-in minimal PDF writer, no extra dep).
Reports label each finding by method: signature | heuristic | ml_model | external | info,
and separate UNKNOWN/unavailable checks from confirmed-clean results."""
from __future__ import annotations
import csv, io, json
from pathlib import Path
from .risk_engine import recommendations_for


def _header_lines(scan: dict):
    # scan: dict with id,name,scan_type,timestamp,risk_level,risk_score,classification,findings,details
    lines = ["=" * 72, "ThreatGuard AI - Security Report", "=" * 72,
             f"Scan ID:      {scan.get('id','-')}",
             f"Name:         {scan.get('name','-')}",
             f"Type:         {scan.get('scan_type','-')}",
             f"Timestamp:    {scan.get('timestamp','-')}",
             f"Risk score:   {scan.get('risk_score','-')}/100",
             f"Risk level:   {scan.get('risk_level','UNKNOWN')}   (UNKNOWN != safe)",
             f"Classification: {scan.get('classification','unknown')}", "",
             "Findings (method: signature=confirmed pattern, heuristic=rule-based,",
             "             ml_model=model prediction, external=reputation service,",
             "             anomaly=z-score outlier vs baseline, info):"]
    for f in scan.get("findings", []):
        lines.append(f"  [+{f.get('weight',0)}] [{f.get('method','heuristic')}] {f.get('title','')}"
                     + (f"  ({f.get('evidence','')})" if f.get("evidence") else "")
                     + (f"  confidence={f.get('confidence')}" if f.get("confidence") is not None else ""))
    if not scan.get("findings"):
        lines.append("  (no findings)")
    lines += ["", "Details:"]
    for k, v in (scan.get("details") or {}).items():
        lines.append(f"  {k}: {json.dumps(v, default=str)[:500]}")
    lines += ["", "Recommendations:"]
    # reconstruct minimal result-like mapping for recommendations
    class R:  # duck-typed
        level = scan.get("risk_level", "UNKNOWN")
        findings = [type("F", (), {"recommendation": f.get("recommendation", "")})() for f in scan.get("findings", [])]
    for r in recommendations_for(R()):
        lines.append(f"  - {r}")
    lines.append("")
    return lines


def to_txt(scan: dict) -> str:
    return "\n".join(_header_lines(scan))


def to_json(scan: dict) -> str:
    return json.dumps(scan, indent=2, default=str)


def to_csv(scan: dict) -> str:
    buf = io.StringIO(); w = csv.writer(buf)
    w.writerow(["scan_id", "name", "type", "timestamp", "risk_score", "risk_level", "classification", "finding", "weight", "method", "evidence"])
    for f in scan.get("findings", []) or [{}]:
        w.writerow([scan.get("id"), scan.get("name"), scan.get("scan_type"), scan.get("timestamp"),
                    scan.get("risk_score"), scan.get("risk_level"), scan.get("classification"),
                    f.get("title", ""), f.get("weight", ""), f.get("method", ""), f.get("evidence", "")])
    return buf.getvalue()


def _escape(s: str) -> str:
    return str(s).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def to_pdf_bytes(scan: dict) -> bytes:
    """Minimal single/multi-page PDF with plain text (stdlib only)."""
    lines = _header_lines(scan)
    pages, cur = [], []
    for ln in lines:
        for chunk in [ln[i:i + 95] for i in range(0, max(len(ln), 1), 95)] or [""]:
            cur.append(chunk)
            if len(cur) >= 52:
                pages.append(cur); cur = []
    if cur or not pages:
        pages.append(cur)
    objects = []  # list of bytes per object (1-indexed)
    def obj(body: bytes) -> int:
        objects.append(body); return len(objects)
    font = obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
    page_ids, content_ids = [], []
    for page_lines in pages:
        stream = "\n".join(
            [f"BT /F1 10 Tf 40 {800 - i * 14} Td ({_escape(t)}) Tj ET" for i, t in enumerate(page_lines)]).encode("latin-1", "replace")
        cid = obj(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream")
        pid = obj(b"<< /Type /Page /Parent 0 0 R /MediaBox [0 0 612 842] /Contents " + str(cid).encode() + b" 0 R /Resources << /Font << /F1 " + str(font).encode() + b" 0 R >> >> >>")
        page_ids.append(pid); content_ids.append(cid)
    pages_id = obj(("<< /Type /Pages /Kids [" + " ".join(f"{p} 0 R" for p in page_ids) + f"] /Count {len(page_ids)} >>").encode())
    # fix parent refs now that pages_id known: rebuild page objects
    for i, pid in enumerate(page_ids):
        objects[pid - 1] = objects[pid - 1].replace(b"/Parent 0 0 R", f"/Parent {pages_id} 0 R".encode())
    catalog = obj(f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode())
    out = bytearray(b"%PDF-1.4\n"); offsets = [0]
    for i, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    for off in offsets[1:]:
        out += f"{off:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objects) + 1} /Root {catalog} 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


def save_report(scan: dict, fmt: str, out_dir: Path | None = None) -> Path:
    from ..config import settings
    out_dir = Path(out_dir or settings.reports_dir); out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"report_{scan.get('id','scan')}_{str(scan.get('name','scan')).replace('/','_').replace(chr(92),'_')[:40]}"
    fmt = fmt.lower()
    path = out_dir / f"{stem}.{fmt}"
    if fmt == "txt":
        path.write_text(to_txt(scan), encoding="utf-8")
    elif fmt == "json":
        path.write_text(to_json(scan), encoding="utf-8")
    elif fmt == "csv":
        path.write_text(to_csv(scan), encoding="utf-8")
    elif fmt == "pdf":
        path.write_bytes(to_pdf_bytes(scan))
    else:
        raise ValueError(f"Unsupported report format: {fmt} (use txt|json|csv|pdf)")
    return path
