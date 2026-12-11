"""Central configuration. Values come from environment / .env file edits here; never hard-code secrets."""
from __future__ import annotations
import os
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _load_dotenv(path: Path = PROJECT_ROOT / ".env") -> None:
    if not path.is_file():
        return
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    except OSError:
        pass


_load_dotenv()


def _env_bool(name: str, default: bool = False) -> bool:
    v = os.getenv(name)
    return default if v is None else v.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, "") or default)
    except ValueError:
        return default


@dataclass
class Settings:
    """All tunables in one place. Risk thresholds are configurable via env or code."""
    db_path: Path = field(default_factory=lambda: PROJECT_ROOT / "threatguard.db")
    reports_dir: Path = field(default_factory=lambda: PROJECT_ROOT / "reports")
    models_dir: Path = field(default_factory=lambda: PROJECT_ROOT / "models")
    rules_dir: Path = field(default_factory=lambda: PROJECT_ROOT / "rules")

    max_file_size_bytes: int = field(default_factory=lambda: _env_int("TG_MAX_FILE_MB", 50) * 1024 * 1024)
    max_archive_entries: int = 500
    max_archive_uncompressed_bytes: int = 200 * 1024 * 1024
    max_archive_depth: int = 3
    archive_bomb_ratio: float = 100.0  # uncompressed / compressed

    network_timeout: float = 5.0
    max_redirects: int = 5
    allow_private_ips: bool = field(default_factory=lambda: _env_bool("TG_ALLOW_PRIVATE_IPS", False))

    # Risk thresholds: LOW 0-29, MEDIUM 30-59, HIGH 60-79, CRITICAL 80-100
    threshold_medium: int = field(default_factory=lambda: _env_int("TG_THRESHOLD_MEDIUM", 30))
    threshold_high: int = field(default_factory=lambda: _env_int("TG_THRESHOLD_HIGH", 60))
    threshold_critical: int = field(default_factory=lambda: _env_int("TG_THRESHOLD_CRITICAL", 80))

    # Optional threat-intelligence keys (empty = that integration disabled, reported as UNAVAILABLE)
    virustotal_api_key: str = field(default_factory=lambda: os.getenv("VIRUSTOTAL_API_KEY", ""))
    google_safe_browsing_api_key: str = field(default_factory=lambda: os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", ""))
    urlhaus_auth_key: str = field(default_factory=lambda: os.getenv("URLHAUS_AUTH_KEY", ""))
    clamav_path: str = field(default_factory=lambda: os.getenv("CLAMAV_PATH", "clamscan"))


settings = Settings()
