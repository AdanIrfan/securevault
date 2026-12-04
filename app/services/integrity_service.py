"""SHA-256 integrity verification.

Two independent checks are performed on the stored file:
1. AES-GCM tag: decryption authenticates every ciphertext byte (and the AAD).
2. SHA-256: the decrypted bytes are hashed and compared with the hash recorded
   at upload time.
A local copy can also be compared against the recorded hash without decrypting.
"""
from dataclasses import dataclass, field

from ..models.base import utcnow
from ..security.hashing import digests_match, sha256_hex
from . import audit_service as audit
from . import file_service
from .errors import IntegrityFailure


@dataclass
class IntegrityResult:
    file: object
    ok: bool
    mode: str                     # "stored" | "local"
    expected: str
    actual: str | None = None
    gcm_ok: bool | None = None
    hash_ok: bool | None = None
    message: str = ""
    checked_at: object = field(default_factory=utcnow)
    local_name: str | None = None
    local_size: int | None = None


def verify_stored(access, user, keys) -> IntegrityResult:
    file = access.file
    try:
        plaintext = file_service.decrypt_file(access, user, keys, purpose="integrity verification")
    except IntegrityFailure as exc:
        result = IntegrityResult(file, False, "stored", file.sha256, actual=exc.actual,
                                 gcm_ok=exc.stage not in ("gcm", "storage"), hash_ok=False if exc.stage == "sha256" else None,
                                 message=str(exc))
    else:
        actual = sha256_hex(plaintext)
        result = IntegrityResult(file, True, "stored", file.sha256, actual=actual, gcm_ok=True, hash_ok=True,
                                 message="The stored file is intact: GCM tag valid and SHA-256 matches.")
    file_service.mark_verified(file, result.ok)
    _log(result, user)
    return result


def verify_local_copy(access, user, data: bytes, filename: str) -> IntegrityResult:
    file = access.file
    actual = sha256_hex(data)
    ok = digests_match(file.sha256, actual)
    result = IntegrityResult(
        file, ok, "local", file.sha256, actual=actual, hash_ok=ok, local_name=filename, local_size=len(data),
        message=("The local copy is identical to the original." if ok else
                 "The local copy does NOT match: it has been modified or is a different file."))
    _log(result, user)
    return result


def _log(result: IntegrityResult, user) -> None:
    what = "stored file" if result.mode == "stored" else f"local copy '{result.local_name}'"
    if result.ok:
        audit.log_event(audit.INTEGRITY_CHECK, user=user, target_type="file", target_id=result.file.public_id,
                        details=f"{what} intact (SHA-256 {result.expected[:16]}…)")
    else:
        audit.log_event(audit.INTEGRITY_FAIL, status="failure", severity="critical", user=user,
                        target_type="file", target_id=result.file.public_id,
                        details=f"{what}: {result.message}"[:500])
