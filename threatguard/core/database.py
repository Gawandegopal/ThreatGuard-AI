"""SQLite scan-history store."""
from __future__ import annotations
import json, sqlite3
from datetime import datetime, timezone
from pathlib import Path
from ..config import settings


class ScanDatabase:
    def __init__(self, db_path: Path | None = None):
        self.path = Path(db_path or settings.db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init()

    def _conn(self):
        c = sqlite3.connect(self.path); c.row_factory = sqlite3.Row; return c

    def _init(self):
        with self._conn() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS scans(
                id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, scan_type TEXT,
                timestamp TEXT, risk_level TEXT, risk_score INTEGER,
                classification TEXT, findings_json TEXT, details_json TEXT)""")

    def save(self, name: str, scan_type: str, result, details: dict) -> int:
        ts = datetime.now(timezone.utc).isoformat()
        with self._conn() as c:
            cur = c.execute("INSERT INTO scans(name,scan_type,timestamp,risk_level,risk_score,classification,findings_json,details_json) VALUES(?,?,?,?,?,?,?,?)",
                            (name, scan_type, ts, result.level, result.score, result.classification,
                             json.dumps([f.to_dict() for f in result.findings]),
                             json.dumps(details, default=str)))
            return cur.lastrowid

    def list(self, limit: int = 50):
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT id,name,scan_type,timestamp,risk_level,risk_score,classification FROM scans ORDER BY id DESC LIMIT ?", (limit,))]

    def get(self, scan_id: int):
        with self._conn() as c:
            r = c.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
            if r is None:
                return None
            d = dict(r)
            d["findings"] = json.loads(d.pop("findings_json") or "[]")
            d["details"] = json.loads(d.pop("details_json") or "{}")
            return d
