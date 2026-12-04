"""Signing files and verifying signatures (RSA-PSS-SHA256)."""
from dataclasses import dataclass, field

from ..extensions import db
from ..models.base import utcnow
from ..models.signature import DigitalSignature
from ..security import crypto_rsa, signatures
from ..security.hashing import sha256_hex
from . import audit_service as audit
from . import file_service
from .errors import AccessDenied, IntegrityFailure


@dataclass
class SignatureResult:
    signature: DigitalSignature
    valid: bool
    mode: str  # "stored" | "local"
    message: str
    computed_sha256: str | None = None
    key_matches_signer: bool = True
    local_name: str | None = None
    checked_at: object = field(default_factory=utcnow)


def signature_for(file, signer=None) -> DigitalSignature | None:
    q = file.signatures
    if signer is not None:
        q = q.filter_by(signer_id=signer.id)
    return q.order_by(DigitalSignature.created_at.desc()).first()


def sign_file(access, user, keys) -> DigitalSignature:
    """Owner signs the decrypted (integrity-checked) content with their signing key."""
    if not access.is_owner:
        raise AccessDenied("only the owner can sign a file")
    file = access.file
    plaintext = file_service.decrypt_file(access, user, keys, purpose="signing")
    sig_bytes = signatures.sign(keys.sign_private, plaintext)
    record = signature_for(file, user) or DigitalSignature(file_id=file.id, signer_id=user.id)
    record.signature = sig_bytes
    record.signed_sha256 = sha256_hex(plaintext)
    record.public_key_pem = user.sign_public_key
    record.public_key_fingerprint = user.sign_key_fingerprint
    record.created_at = utcnow()
    record.last_verified_at = None
    record.last_verified_ok = None
    db.session.add(record)
    db.session.commit()
    audit.log_event(audit.SIGNATURE_CREATE, user=user, target_type="file", target_id=file.public_id,
                    details=f"RSA-PSS-SHA256 signature ({len(sig_bytes) * 8} bits) with key {user.sign_key_fingerprint[:19]}")
    return record


def _finish(sig: DigitalSignature, result: SignatureResult, user) -> SignatureResult:
    if result.mode == "stored":
        sig.last_verified_at = utcnow()
        sig.last_verified_ok = result.valid
        db.session.commit()
    what = "stored file" if result.mode == "stored" else f"local copy '{result.local_name}'"
    if result.valid:
        audit.log_event(audit.SIGNATURE_VERIFY, user=user, target_type="file", target_id=sig.file.public_id,
                        details=f"Signature by {sig.signer.username} valid for {what}")
    else:
        audit.log_event(audit.SIGNATURE_FAIL, status="failure", severity="critical", user=user,
                        target_type="file", target_id=sig.file.public_id,
                        details=f"Signature by {sig.signer.username} INVALID for {what}: {result.message}"[:500])
    return result


def _check(sig: DigitalSignature, data: bytes) -> tuple[bool, bool]:
    public_key = crypto_rsa.load_public_key(sig.public_key_pem)
    valid = signatures.verify(public_key, sig.signature, data)
    key_matches = sig.public_key_fingerprint == sig.signer.sign_key_fingerprint
    return valid, key_matches


def verify_stored(access, user, keys, sig: DigitalSignature) -> SignatureResult:
    try:
        plaintext = file_service.decrypt_file(access, user, keys, purpose="signature verification")
    except IntegrityFailure as exc:
        result = SignatureResult(sig, False, "stored", f"File content was modified ({exc}); signature cannot match.")
        return _finish(sig, result, user)
    valid, key_matches = _check(sig, plaintext)
    msg = (f"Valid signature: the file is exactly what {sig.signer.username} signed."
           if valid else "Signature does NOT match the current file content.")
    if valid and not key_matches:
        msg += " Note: the signer's current signing key differs from the key used to sign."
    return _finish(sig, SignatureResult(sig, valid, "stored", msg, sha256_hex(plaintext), key_matches), user)


def verify_local_copy(access, user, sig: DigitalSignature, data: bytes, filename: str) -> SignatureResult:
    valid, key_matches = _check(sig, data)
    msg = (f"Valid: this copy is authentic and unmodified (signed by {sig.signer.username})."
           if valid else "INVALID: this copy was modified or was not signed by this key.")
    return _finish(sig, SignatureResult(sig, valid, "local", msg, sha256_hex(data), key_matches, filename), user)
