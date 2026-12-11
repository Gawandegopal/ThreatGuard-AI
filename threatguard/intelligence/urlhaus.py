"""Re-export shim (implementation lives in reputation.py)."""
from .reputation import urlhaus_lookup
__all__ = ["urlhaus_lookup"]
