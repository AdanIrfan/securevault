"""Unit tests for cryptographic primitives (no Flask app needed)."""
import pytest

from app.security import crypto_aes, crypto_rsa, signatures
from app.security.hashing import digests_match, sha256_hex


@pytest.fixture(scope="module")
def rsa_key():
    return crypto_rsa.generate_private_key(2048)


# ---------------------------------------------------------------- AES-256-GCM
def test_aes_roundtrip():
    key = crypto_aes.generate_key()
    assert len(key) == 32
    nonce, ct = crypto_aes.encrypt(key, b"secret data", b"aad")
    assert len(nonce) == 12
    assert ct != b"secret data" and len(ct) == len(b"secret data") + 16  # 16-byte GCM tag
    assert crypto_aes.decrypt(key, nonce, ct, b"aad") == b"secret data"


def test_aes_nonce_and_key_unique():
    key = crypto_aes.generate_key()
    nonces = {crypto_aes.encrypt(key, b"x")[0] for _ in range(200)}
    assert len(nonces) == 200
    assert crypto_aes.generate_key() != crypto_aes.generate_key()


def test_aes_detects_ciphertext_tampering():
    key = crypto_aes.generate_key()
    nonce, ct = crypto_aes.encrypt(key, b"important payload")
    tampered = bytearray(ct)
    tampered[0] ^= 1
    with pytest.raises(crypto_aes.DecryptionError):
        crypto_aes.decrypt(key, nonce, bytes(tampered))


def test_aes_rejects_wrong_key_and_aad():
    key = crypto_aes.generate_key()
    nonce, ct = crypto_aes.encrypt(key, b"data", b"file-1")
    with pytest.raises(crypto_aes.DecryptionError):
        crypto_aes.decrypt(crypto_aes.generate_key(), nonce, ct, b"file-1")
    with pytest.raises(crypto_aes.DecryptionError):
        crypto_aes.decrypt(key, nonce, ct, b"file-2")


def test_aes_requires_256_bit_key():
    with pytest.raises(ValueError):
        crypto_aes.encrypt(b"short", b"data")


def test_seal_open_roundtrip():
    key = crypto_aes.generate_key()
    blob = crypto_aes.seal(key, b"payload", b"ctx")
    assert crypto_aes.open_sealed(key, blob, b"ctx") == b"payload"
    with pytest.raises(crypto_aes.DecryptionError):
        crypto_aes.open_sealed(key, blob[:10])


# ---------------------------------------------------------------- RSA
def test_rsa_key_generation(rsa_key):
    assert rsa_key.key_size == 2048
    assert rsa_key.public_key().public_numbers().e == 65537
    with pytest.raises(ValueError):
        crypto_rsa.generate_private_key(1024)


def test_public_key_pem_and_fingerprint(rsa_key):
    pem = crypto_rsa.public_key_pem(rsa_key)
    assert pem.startswith("-----BEGIN PUBLIC KEY-----")
    fp = crypto_rsa.fingerprint(pem)
    assert len(fp.split(":")) == 8 and fp == crypto_rsa.fingerprint(pem)


def test_oaep_wrap_unwrap(rsa_key):
    dek = crypto_aes.generate_key()
    wrapped = crypto_rsa.wrap_key(rsa_key.public_key(), dek)
    assert wrapped != dek and len(wrapped) == 256
    assert crypto_rsa.unwrap_key(rsa_key, wrapped) == dek
    # OAEP is randomized: wrapping twice gives different ciphertexts
    assert crypto_rsa.wrap_key(rsa_key.public_key(), dek) != wrapped


def test_oaep_unwrap_with_wrong_key_fails(rsa_key):
    other = crypto_rsa.generate_private_key(2048)
    wrapped = crypto_rsa.wrap_key(rsa_key.public_key(), crypto_aes.generate_key())
    with pytest.raises(ValueError):
        crypto_rsa.unwrap_key(other, wrapped)


def test_private_key_protection(rsa_key):
    salt = crypto_rsa.new_salt()
    params = crypto_rsa.kdf_params(1, 8192, 1)
    kek = crypto_rsa.derive_kek("Correct-Horse-9!", salt, params)
    assert len(kek) == 32
    assert kek == crypto_rsa.derive_kek("Correct-Horse-9!", salt, params)  # deterministic
    blob = crypto_rsa.protect_private_key(rsa_key, kek, b"user:enc")
    assert b"PRIVATE KEY" not in blob
    assert crypto_rsa.private_key_to_der(rsa_key) not in blob
    restored = crypto_rsa.unprotect_private_key(blob, kek, b"user:enc")
    assert restored.private_numbers() == rsa_key.private_numbers()
    wrong = crypto_rsa.derive_kek("wrong password", salt, params)
    with pytest.raises(crypto_rsa.KeyUnlockError):
        crypto_rsa.unprotect_private_key(blob, wrong, b"user:enc")
    with pytest.raises(crypto_rsa.KeyUnlockError):
        crypto_rsa.unprotect_private_key(blob, kek, b"user:sign")  # AAD binds purpose


# ---------------------------------------------------------------- SHA-256
def test_sha256_known_vector():
    assert sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_sha256_avalanche_and_compare():
    a, b = sha256_hex(b"hello world"), sha256_hex(b"hello World")
    assert a != b
    assert digests_match(a, a.upper())
    assert not digests_match(a, b)


# ---------------------------------------------------------------- RSA-PSS
def test_signature_sign_verify(rsa_key):
    sig = signatures.sign(rsa_key, b"contract v1")
    assert len(sig) == 256
    assert signatures.verify(rsa_key.public_key(), sig, b"contract v1")


def test_signature_detects_modification(rsa_key):
    sig = signatures.sign(rsa_key, b"contract v1")
    assert not signatures.verify(rsa_key.public_key(), sig, b"contract v2")
    bad = bytearray(sig)
    bad[5] ^= 1
    assert not signatures.verify(rsa_key.public_key(), bytes(bad), b"contract v1")


def test_signature_wrong_key_fails(rsa_key):
    other = crypto_rsa.generate_private_key(2048)
    sig = signatures.sign(other, b"data")
    assert not signatures.verify(rsa_key.public_key(), sig, b"data")


def test_pss_is_randomized(rsa_key):
    assert signatures.sign(rsa_key, b"x") != signatures.sign(rsa_key, b"x")
