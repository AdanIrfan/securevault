"""AES-256-GCM authenticated encryption.

GCM provides confidentiality *and* integrity: decryption fails with
``DecryptionError`` if the ciphertext, nonce, tag or associated data (AAD) was
modified in any way.
"""
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_BYTES = 32    # 256-bit key
NONCE_BYTES = 12  # 96-bit nonce, the size recommended for GCM (NIST SP 800-38D)
TAG_BYTES = 16    # 128-bit authentication tag appended to the ciphertext
ALGORITHM = "AES-256-GCM"


class DecryptionError(Exception):
    """Ciphertext failed authentication (tampered, wrong key, or wrong AAD)."""


def generate_key() -> bytes:
    """Fresh random 256-bit key from the OS CSPRNG."""
    return AESGCM.generate_key(bit_length=256)


def encrypt(key: bytes, plaintext: bytes, aad: bytes | None = None) -> tuple[bytes, bytes]:
    """Encrypt ``plaintext``. Returns ``(nonce, ciphertext_with_tag)``.

    A new random nonce is generated for every call, so a (key, nonce) pair is
    never reused.
    """
    if len(key) != KEY_BYTES:
        raise ValueError("AES-256 requires a 32-byte key")
    nonce = os.urandom(NONCE_BYTES)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes | None = None) -> bytes:
    """Decrypt and authenticate. Raises ``DecryptionError`` on any tampering."""
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError("authentication tag mismatch") from exc


def seal(key: bytes, plaintext: bytes, aad: bytes | None = None) -> bytes:
    """Encrypt and return a single blob ``nonce || ciphertext || tag``."""
    nonce, ct = encrypt(key, plaintext, aad)
    return nonce + ct


def open_sealed(key: bytes, blob: bytes, aad: bytes | None = None) -> bytes:
    """Inverse of :func:`seal`."""
    if len(blob) < NONCE_BYTES + TAG_BYTES:
        raise DecryptionError("blob too short")
    return decrypt(key, blob[:NONCE_BYTES], blob[NONCE_BYTES:], aad)
