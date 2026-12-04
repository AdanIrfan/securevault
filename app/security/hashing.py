"""SHA-256 hashing helpers (integrity verification)."""
import hashlib
import hmac

CHUNK = 64 * 1024


def sha256_hex(data: bytes) -> str:
    """Hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def sha256_stream(stream) -> str:
    """Hex SHA-256 of a file-like object, read in chunks (does not load all at once)."""
    h = hashlib.sha256()
    for chunk in iter(lambda: stream.read(CHUNK), b""):
        h.update(chunk)
    return h.hexdigest()


def digests_match(expected_hex: str, actual_hex: str) -> bool:
    """Constant-time comparison so timing does not reveal how many characters matched."""
    return hmac.compare_digest(expected_hex.lower().encode(), actual_hex.lower().encode())
