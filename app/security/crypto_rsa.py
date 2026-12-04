"""RSA key management: key generation, OAEP key wrapping and private-key protection.

* Key wrapping: RSA-OAEP with SHA-256 and MGF1-SHA256 encrypts 256-bit AES file keys.
* Private keys are never stored in the clear. They are serialised as PKCS#8 DER
  and sealed with AES-256-GCM under a key-encryption key (KEK) derived from the
  user's password with Argon2id (memory-hard, random per-user salt).
"""
import json
import os

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from . import crypto_aes

PUBLIC_EXPONENT = 65537
WRAP_ALGORITHM = "RSA-OAEP-SHA256"
KDF_ALGORITHM = "Argon2id"
SALT_BYTES = 16

_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


class KeyUnlockError(Exception):
    """The private key could not be decrypted (wrong password or corrupted blob)."""


# ---------------------------------------------------------------- key generation
def generate_private_key(key_size: int = 3072) -> rsa.RSAPrivateKey:
    if key_size < 2048:
        raise ValueError("RSA keys below 2048 bits are not allowed")
    return rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=key_size)


def public_key_pem(private_or_public) -> str:
    pub = private_or_public.public_key() if hasattr(private_or_public, "public_key") else private_or_public
    return pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def load_public_key(pem: str) -> rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(pem.encode())
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("not an RSA public key")
    return key


def fingerprint(public_pem: str) -> str:
    """SHA-256 over the DER SubjectPublicKeyInfo, shown as grouped hex (first 16 bytes)."""
    from .hashing import sha256_hex
    der = load_public_key(public_pem).public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    digest = sha256_hex(der)[:32].upper()
    return ":".join(digest[i:i + 4] for i in range(0, 32, 4))


# ---------------------------------------------------------------- OAEP wrapping
def wrap_key(public_key: rsa.RSAPublicKey, key: bytes) -> bytes:
    """Encrypt a symmetric key for the holder of ``public_key`` (RSA-OAEP-SHA256)."""
    return public_key.encrypt(key, _OAEP)


def unwrap_key(private_key: rsa.RSAPrivateKey, wrapped: bytes) -> bytes:
    return private_key.decrypt(wrapped, _OAEP)


# ---------------------------------------------------------------- private-key protection
def new_salt() -> bytes:
    return os.urandom(SALT_BYTES)


def kdf_params(time_cost: int, memory_cost: int, parallelism: int) -> str:
    return json.dumps({"alg": KDF_ALGORITHM, "t": time_cost, "m": memory_cost, "p": parallelism})


def derive_kek(password: str, salt: bytes, params_json: str) -> bytes:
    """Derive a 256-bit key-encryption key from the password with Argon2id."""
    p = json.loads(params_json)
    return hash_secret_raw(secret=password.encode(), salt=salt, time_cost=p["t"],
                           memory_cost=p["m"], parallelism=p["p"], hash_len=32, type=Type.ID)


def private_key_to_der(private_key: rsa.RSAPrivateKey) -> bytes:
    # Unencrypted DER exists only in memory, immediately sealed by the caller.
    return private_key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())


def load_private_der(der: bytes) -> rsa.RSAPrivateKey:
    key = serialization.load_der_private_key(der, password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("not an RSA private key")
    return key


def protect_private_key(private_key: rsa.RSAPrivateKey, kek: bytes, aad: bytes) -> bytes:
    """Seal a private key with AES-256-GCM. AAD binds the blob to its owner and purpose."""
    return crypto_aes.seal(kek, private_key_to_der(private_key), aad)


def unprotect_private_key(blob: bytes, kek: bytes, aad: bytes) -> rsa.RSAPrivateKey:
    try:
        return load_private_der(crypto_aes.open_sealed(kek, blob, aad))
    except (crypto_aes.DecryptionError, ValueError) as exc:
        raise KeyUnlockError("could not decrypt private key") from exc
