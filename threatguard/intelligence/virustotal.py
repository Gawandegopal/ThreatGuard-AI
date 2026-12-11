"""Re-export shim (implementation lives in reputation.py)."""
from .reputation import virustotal_url, virustotal_hash
__all__ = ["virustotal_url", "virustotal_hash"]
