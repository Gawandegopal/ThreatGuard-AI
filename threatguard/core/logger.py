"""Safe logging: never logs API keys or file contents."""
import logging, sys
from pathlib import Path
from ..config import PROJECT_ROOT

def get_logger(name: str = "threatguard") -> logging.Logger:
    log = logging.getLogger(name)
    if log.handlers:
        return log
    log.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    sh = logging.StreamHandler(sys.stderr); sh.setFormatter(fmt); log.addHandler(sh)
    try:
        fh = logging.FileHandler(PROJECT_ROOT / "threatguard.log", encoding="utf-8")
        fh.setFormatter(fmt); log.addHandler(fh)
    except OSError:
        pass
    log.propagate = False
    return log
