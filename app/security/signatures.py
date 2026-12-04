"""RSA-PSS digital signatures with SHA-256.

Signatures differ from encryption: encryption hides content (confidentiality),
whereas a signature proves *who* produced the content and that it has not
changed since (authenticity, integrity, non-repudiation). Signing uses the
signer's PRIVATE signing key; anyone with the PUBLIC key can verify.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ALGORITHM = "RSA-PSS-SHA256"


def _pss() -> padding.PSS:
    # MGF1 with SHA-256 and the maximum salt length (recommended for PSS).
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def sign(private_key: rsa.RSAPrivateKey, data: bytes) -> bytes:
    """Sign ``data``; the library hashes it with SHA-256 internally."""
    return private_key.sign(data, _pss(), hashes.SHA256())


def verify(public_key: rsa.RSAPublicKey, signature: bytes, data: bytes) -> bool:
    try:
        public_key.verify(signature, data, _pss(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False
