"""RSA key lifecycle for users: generation, unlocking, session vault, rotation of the KEK."""
from dataclasses import dataclass

from flask import current_app, session

from ..extensions import db
from ..models.base import utcnow
from ..models.user import User
from ..security import crypto_rsa, passwords
from ..security.key_vault import vault
from . import audit_service as audit

ENC = "enc"
SIGN = "sign"


class VaultLocked(Exception):
    """The session has no unlocked private keys (e.g. after a server restart)."""


class WrongPassword(Exception):
    pass


@dataclass
class UnlockedKeys:
    enc_private: object  # RSAPrivateKey used for OAEP unwrapping
    sign_private: object  # RSAPrivateKey used for PSS signing


def _kdf_params() -> str:
    cfg = current_app.config
    return crypto_rsa.kdf_params(cfg["KDF_TIME_COST"], cfg["KDF_MEMORY_COST_KIB"], cfg["KDF_PARALLELISM"])


def _seal_keys(user: User, password: str, enc_priv, sign_priv) -> None:
    """(Re)encrypt both private keys under a fresh salt + Argon2id-derived KEK."""
    user.key_salt = crypto_rsa.new_salt()
    user.kdf_params = _kdf_params()
    kek = crypto_rsa.derive_kek(password, user.key_salt, user.kdf_params)
    user.enc_private_key_sealed = crypto_rsa.protect_private_key(enc_priv, kek, user.key_aad(ENC))
    user.sign_private_key_sealed = crypto_rsa.protect_private_key(sign_priv, kek, user.key_aad(SIGN))


def generate_user_keys(user: User, password: str) -> UnlockedKeys:
    size = current_app.config["RSA_KEY_SIZE"]
    enc_priv = crypto_rsa.generate_private_key(size)
    sign_priv = crypto_rsa.generate_private_key(size)
    user.enc_public_key = crypto_rsa.public_key_pem(enc_priv)
    user.sign_public_key = crypto_rsa.public_key_pem(sign_priv)
    user.enc_key_fingerprint = crypto_rsa.fingerprint(user.enc_public_key)
    user.sign_key_fingerprint = crypto_rsa.fingerprint(user.sign_public_key)
    user.key_size = size
    user.keys_created_at = utcnow()
    _seal_keys(user, password, enc_priv, sign_priv)
    db.session.commit()
    audit.log_event(audit.KEYS_GENERATED, user=user, target_type="user", target_id=user.public_id,
                    details=f"RSA-{size} encryption + signing key pairs; private keys sealed with Argon2id/AES-GCM")
    return UnlockedKeys(enc_priv, sign_priv)


def decrypt_user_keys(user: User, password: str) -> UnlockedKeys:
    kek = crypto_rsa.derive_kek(password, user.key_salt, user.kdf_params)
    try:
        return UnlockedKeys(
            crypto_rsa.unprotect_private_key(user.enc_private_key_sealed, kek, user.key_aad(ENC)),
            crypto_rsa.unprotect_private_key(user.sign_private_key_sealed, kek, user.key_aad(SIGN)),
        )
    except crypto_rsa.KeyUnlockError as exc:
        raise WrongPassword("private keys could not be unlocked") from exc


# ----------------------------------------------------------------- session vault
def _ttl() -> int:
    return int(current_app.config["PERMANENT_SESSION_LIFETIME"].total_seconds())


def store_in_session(user: User, keys: UnlockedKeys) -> None:
    vault.drop(session.get("vault_token"))  # never leave a superseded entry in memory
    token, wrap_key = vault.put(user.public_id, {
        ENC: crypto_rsa.private_key_to_der(keys.enc_private),
        SIGN: crypto_rsa.private_key_to_der(keys.sign_private),
    }, _ttl())
    session["vault_token"] = token
    session["vault_key"] = wrap_key.hex()


def unlock_session(user: User, password: str) -> UnlockedKeys:
    """Decrypt the user's keys with their password and keep them for this session."""
    if not user.has_keys:
        keys = generate_user_keys(user, password)  # legacy/admin-created accounts
    else:
        keys = decrypt_user_keys(user, password)
    store_in_session(user, keys)
    return keys


def session_keys(user: User) -> UnlockedKeys:
    token, key_hex = session.get("vault_token"), session.get("vault_key")
    if not token or not key_hex:
        raise VaultLocked()
    ders = vault.get(token, bytes.fromhex(key_hex), user.public_id, _ttl())
    if not ders:
        raise VaultLocked()
    return UnlockedKeys(crypto_rsa.load_private_der(ders[ENC]), crypto_rsa.load_private_der(ders[SIGN]))


def is_unlocked(user: User) -> bool:
    try:
        session_keys(user)
        return True
    except VaultLocked:
        return False


def lock_session() -> None:
    vault.drop(session.pop("vault_token", None))
    session.pop("vault_key", None)


def change_password(user: User, current_password: str, new_password: str) -> None:
    """Verify the old password, then re-hash and re-seal private keys under the new one."""
    if not passwords.verify_password(user.password_hash, current_password):
        raise WrongPassword("current password is incorrect")
    keys = decrypt_user_keys(user, current_password)
    user.password_hash = passwords.hash_password(new_password)
    user.password_changed_at = utcnow()
    _seal_keys(user, new_password, keys.enc_private, keys.sign_private)
    db.session.commit()
    # Other sessions of this user keep working until they expire; this one is refreshed.
    store_in_session(user, keys)
    audit.log_event(audit.PASSWORD_CHANGE, user=user, severity="warning",
                    details="Password changed; private keys re-sealed with a new salt and KEK")
