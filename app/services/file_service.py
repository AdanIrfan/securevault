"""Encrypted file storage: upload, authorization, decryption, inspection, deletion.

Encryption workflow (upload)
    plaintext --SHA-256--> stored hash
    DEK = random 256-bit key, nonce = random 96 bits
    ciphertext = AES-256-GCM(DEK, nonce, plaintext, AAD=file id)   -> storage/<uuid>.enc
    wrapped DEK = RSA-OAEP-SHA256(owner public key, DEK)           -> FileKey row
The DEK itself is never persisted.
"""
import base64
import math
from collections import Counter
from dataclasses import dataclass

from flask import current_app

from ..extensions import db
from ..models.base import new_public_id, utcnow
from ..models.file import File, FileKey
from ..models.user import User
from ..security import crypto_aes, crypto_rsa
from ..security.hashing import digests_match, sha256_hex
from ..security.validators import validate_upload
from . import audit_service as audit
from . import storage
from .errors import AccessDenied, FileNotFound, IntegrityFailure

# Access levels, ordered by privilege
VIEW, DOWNLOAD, OWNER = "view", "download", "owner"
_LEVEL = {VIEW: 1, DOWNLOAD: 2, OWNER: 3}


@dataclass
class Access:
    file: File
    level: str          # view | download | owner
    share: object = None

    @property
    def is_owner(self) -> bool:
        return self.level == OWNER

    @property
    def can_download(self) -> bool:
        return _LEVEL[self.level] >= _LEVEL[DOWNLOAD]


# ----------------------------------------------------------------------- upload
def upload_file(owner: User, file_storage, description: str | None = None) -> File:
    cfg = current_app.config
    upload = validate_upload(file_storage, cfg["ALLOWED_EXTENSIONS"], cfg["MAX_UPLOAD_MB"] * 1024 * 1024)

    public_id = new_public_id()
    record = File(public_id=public_id, owner_id=owner.id, original_filename=upload.filename,
                  extension=upload.extension, mime_type=upload.mime_type,
                  description=(description or "").strip()[:300] or None,
                  size_bytes=len(upload.data), sha256=sha256_hex(upload.data),
                  storage_name=f"{new_public_id()}.enc", nonce=b"")

    # 1) Fresh per-file key; 2) authenticated encryption bound to this record via AAD.
    dek = crypto_aes.generate_key()
    record.nonce, ciphertext = crypto_aes.encrypt(dek, upload.data, record.aad())
    record.encrypted_size = len(ciphertext)

    # 3) Wrap the DEK for the owner. Only the wrapped form is stored.
    owner_pub = crypto_rsa.load_public_key(owner.enc_public_key)
    record.keys.append(FileKey(user_id=owner.id, wrapped_key=crypto_rsa.wrap_key(owner_pub, dek),
                               key_fingerprint=owner.enc_key_fingerprint))
    storage.write_blob(record.storage_name, ciphertext)
    try:
        db.session.add(record)
        db.session.commit()
    except Exception:
        db.session.rollback()
        storage.delete_blob(record.storage_name)
        raise
    del dek

    audit.log_event(audit.FILE_UPLOAD, user=owner, target_type="file", target_id=public_id,
                    details=f"{record.original_filename} ({record.size_bytes} bytes), SHA-256 {record.sha256[:16]}…")
    audit.log_event(audit.FILE_ENCRYPT, user=owner, target_type="file", target_id=public_id,
                    details=f"AES-256-GCM, 96-bit nonce, DEK wrapped with RSA-OAEP-SHA256 ({owner.enc_key_fingerprint[:19]})")
    return record


# ---------------------------------------------------------------- authorization
def _active_share(file: File, user: User):
    """Returns the user's active share of ``file`` or None."""
    from . import share_service  # local import avoids a cycle
    return share_service.active_share(file, user)


def get_access(user: User, public_id: str, required: str = VIEW) -> Access:
    """Central authorization check for every file operation (backend-enforced).

    Raises FileNotFound for unknown ids and AccessDenied (audited) when the user
    is neither the owner nor an active share recipient with sufficient permission.
    """
    file = db.session.execute(db.select(File).filter_by(public_id=public_id)).scalar_one_or_none()
    if file is None:
        raise FileNotFound(public_id)
    if file.owner_id == user.id:
        access = Access(file, OWNER)
    else:
        share = _active_share(file, user)
        access = Access(file, share.permission, share) if share else None
    if access is None or _LEVEL[access.level] < _LEVEL[required]:
        audit.log_event(audit.UNAUTHORIZED, status="failure", severity="critical", user=user,
                        target_type="file", target_id=public_id,
                        details=f"Denied '{required}' access to a file owned by user #{file.owner_id}")
        raise AccessDenied(public_id)
    return access


def accessible_files_query(user: User):
    """Files the user owns or has an active share for."""
    from . import share_service
    shared_ids = share_service.active_shared_file_ids_subquery(user)
    return db.select(File).where((File.owner_id == user.id) | (File.id.in_(shared_ids)))


# -------------------------------------------------------------------- decryption
def unwrap_dek(file: File, user: User, keys) -> bytes:
    file_key = file.keys.filter_by(user_id=user.id).first()
    if file_key is None:
        raise AccessDenied("no wrapped key for this user")
    try:
        return crypto_rsa.unwrap_key(keys.enc_private, file_key.wrapped_key)
    except ValueError as exc:
        raise AccessDenied("key unwrap failed") from exc


def decrypt_file(access: Access, user: User, keys, *, purpose: str = "download") -> bytes:
    """Decrypt with the caller's own wrapped key, then verify GCM tag and SHA-256.

    Raises IntegrityFailure if the blob was modified or the hash does not match.
    """
    file = access.file
    dek = unwrap_dek(file, user, keys)
    try:
        ciphertext = storage.read_blob(file.storage_name)
    except FileNotFoundError as exc:
        raise IntegrityFailure("encrypted blob is missing from storage", stage="storage") from exc
    try:
        plaintext = crypto_aes.decrypt(dek, file.nonce, ciphertext, file.aad())
    except crypto_aes.DecryptionError as exc:
        raise IntegrityFailure("GCM authentication failed: ciphertext was modified", stage="gcm") from exc
    actual = sha256_hex(plaintext)
    if not digests_match(file.sha256, actual):
        raise IntegrityFailure("SHA-256 mismatch", stage="sha256", expected=file.sha256, actual=actual)
    audit.log_event(audit.FILE_DECRYPT, user=user, target_type="file", target_id=file.public_id,
                    details=f"Decrypted for {purpose}; GCM tag and SHA-256 verified")
    return plaintext


def record_download(access: Access, user: User) -> None:
    access.file.download_count = (access.file.download_count or 0) + 1
    db.session.commit()
    audit.log_event(audit.FILE_DOWNLOAD, user=user, target_type="file", target_id=access.file.public_id,
                    details=f"{access.file.original_filename} ({access.level})")


# --------------------------------------------------------------------- inspection
def shannon_entropy(data: bytes) -> float:
    """Bits per byte (0–8). Good ciphertext is ≈ 8; text is typically 4–5."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def decode_text(data: bytes) -> str:
    """Best-effort text decoding: UTF-8 first, then Windows-1252 (common for Excel CSVs)."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        if exc.start >= len(data) - 3:  # multibyte character cut at the preview boundary
            return data[:exc.start].decode("utf-8")
        return data.decode("cp1252", errors="replace")


def hexdump(data: bytes, length: int = 192) -> str:
    chunk = data[:length]
    lines = []
    for off in range(0, len(chunk), 16):
        row = chunk[off:off + 16]
        hexpart = " ".join(f"{b:02x}" for b in row)
        asci = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"{off:08x}  {hexpart:<47}  {asci}")
    return "\n".join(lines)


def inspect_encryption(access: Access, user: User, keys) -> dict:
    """Side-by-side view of the stored ciphertext and the decrypted plaintext."""
    file = access.file
    # Decrypt first: it raises IntegrityFailure (stage "storage") if the blob is missing.
    plaintext = decrypt_file(access, user, keys, purpose="encryption inspector")
    ciphertext = storage.read_blob(file.storage_name)
    file_key = file.keys.filter_by(user_id=user.id).first()
    sample = 65536
    text_preview = None
    if file.extension in {"txt", "md", "csv", "json", "log"}:
        text_preview = decode_text(plaintext[:600])
    return {
        "cipher_hex": hexdump(ciphertext),
        "plain_hex": hexdump(plaintext),
        "text_preview": text_preview,
        "cipher_entropy": round(shannon_entropy(ciphertext[:sample]), 3),
        "plain_entropy": round(shannon_entropy(plaintext[:sample]), 3),
        "nonce_hex": file.nonce.hex(),
        "tag_hex": ciphertext[-crypto_aes.TAG_BYTES:].hex(),
        "wrapped_key_b64": base64.b64encode(file_key.wrapped_key).decode() if file_key else "",
        "wrapped_key_bits": len(file_key.wrapped_key) * 8 if file_key else 0,
        "aad": file.aad().decode(),
        "plain_size": len(plaintext),
        "cipher_size": len(ciphertext),
        "sha256_now": sha256_hex(plaintext),
    }


# ----------------------------------------------------------------------- deletion
def delete_file(access: Access, user: User) -> None:
    if not access.is_owner:
        raise AccessDenied("only the owner can delete a file")
    file = access.file
    name, public_id, storage_name = file.original_filename, file.public_id, file.storage_name
    db.session.delete(file)  # cascades to keys, shares and signatures
    db.session.commit()
    storage.delete_blob(storage_name)
    audit.log_event(audit.FILE_DELETE, user=user, severity="warning", target_type="file", target_id=public_id,
                    details=f"{name} deleted; encrypted blob and all wrapped keys destroyed")


def mark_verified(file: File, ok: bool) -> None:
    file.last_verified_at = utcnow()
    file.last_verified_ok = ok
    db.session.commit()
