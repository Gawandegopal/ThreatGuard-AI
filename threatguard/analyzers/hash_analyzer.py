"""Hash analysis is a thin wrapper so scanners stay consistent (hashes are identifiers, not verdicts)."""
from ..utils.file_utils import hashes as file_hashes

def hash_file(path) -> dict:
    return file_hashes(path)
