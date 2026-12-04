"""SHA-256 integrity verification and RSA-PSS digital signatures, end to end."""
import io
import zipfile

from app.extensions import db
from app.models import AuditLog, DigitalSignature

from .conftest import tamper_blob, upload


def _compare(client, url, pid, content):
    return client.post(url, data={"file_id": pid, "local_file": (io.BytesIO(content), "copy.txt")},
                       content_type="multipart/form-data")


def _count(app, event):
    with app.app_context():
        return db.session.execute(db.select(db.func.count(AuditLog.id)).filter_by(event_type=event)).scalar()


def test_integrity_intact(app, make_user):
    alice = make_user("alice")
    _, pid = upload(alice, b"stable content")
    resp = alice.post(f"/integrity/{pid}/verify")
    assert resp.status_code == 200 and b"INTACT" in resp.data
    assert _count(app, "integrity_verified") == 1


def test_integrity_detects_tampered_blob(app, make_user):
    alice = make_user("alice")
    _, pid = upload(alice, b"stable content that will be tampered")
    tamper_blob(app, pid)
    resp = alice.post(f"/integrity/{pid}/verify")
    assert b"MODIFIED" in resp.data and b"authentication failed" in resp.data
    assert _count(app, "integrity_failed") == 1
    tamper_blob(app, pid)  # flipping the same bit again restores the original
    assert b"INTACT" in alice.post(f"/integrity/{pid}/verify").data


def test_integrity_local_copy(app, make_user):
    alice = make_user("alice")
    _, pid = upload(alice, b"grade: A\n")
    assert b"INTACT" in _compare(alice, "/integrity/compare", pid, b"grade: A\n").data
    resp = _compare(alice, "/integrity/compare", pid, b"grade: A+\n")
    assert b"MODIFIED" in resp.data


def test_integrity_verify_all(make_user):
    alice = make_user("alice")
    upload(alice, b"one")
    upload(alice, b"two")
    resp = alice.post("/integrity/verify-all")
    assert resp.status_code == 200 and resp.data.count(b"INTACT") == 2


def test_sign_and_verify(app, make_user):
    alice = make_user("alice")
    _, pid = upload(alice, b"I agree to the terms.")
    assert alice.post(f"/signatures/{pid}/sign").status_code == 302
    with app.app_context():
        sig = db.session.execute(db.select(DigitalSignature)).scalar_one()
        assert sig.algorithm == "RSA-PSS-SHA256" and len(sig.signature) == 256
        assert "BEGIN PUBLIC KEY" in sig.public_key_pem
    resp = alice.post(f"/signatures/{pid}/verify")
    assert b"SIGNATURE VALID" in resp.data
    assert _count(app, "file_signed") == 1 and _count(app, "signature_verified") == 1


def test_signature_detects_modified_file(app, make_user):
    alice = make_user("alice")
    _, pid = upload(alice, b"I agree to pay 100 PKR.")
    alice.post(f"/signatures/{pid}/sign")
    resp = _compare(alice, "/signatures/compare", pid, b"I agree to pay 900 PKR.")
    assert b"SIGNATURE INVALID" in resp.data
    assert b"SIGNATURE VALID" in _compare(alice, "/signatures/compare", pid, b"I agree to pay 100 PKR.").data
    tamper_blob(app, pid)
    assert b"SIGNATURE INVALID" in alice.post(f"/signatures/{pid}/verify").data
    assert _count(app, "signature_failed") == 2


def test_resign_replaces_signature(app, make_user):
    alice = make_user("alice")
    _, pid = upload(alice, b"v1")
    alice.post(f"/signatures/{pid}/sign")
    alice.post(f"/signatures/{pid}/sign")
    with app.app_context():
        assert db.session.execute(db.select(db.func.count(DigitalSignature.id))).scalar() == 1


def test_signature_export_bundle(make_user):
    alice = make_user("alice")
    _, pid = upload(alice, b"exportable", "doc.txt")
    alice.post(f"/signatures/{pid}/sign")
    resp = alice.get(f"/signatures/{pid}/export")
    names = zipfile.ZipFile(io.BytesIO(resp.data)).namelist()
    assert {"doc.txt.sig", "signer_public.pem", "signature.json"} <= set(names)


def test_only_owner_can_sign(make_user):
    alice, bob = make_user("alice"), make_user("bob")
    _, pid = upload(alice, b"alice's file")
    alice.post(f"/files/{pid}/share", data={"username": "bob", "permission": "download"})
    assert bob.post(f"/signatures/{pid}/sign").status_code == 403
    alice.post(f"/signatures/{pid}/sign")
    assert b"SIGNATURE VALID" in bob.post(f"/signatures/{pid}/verify").data  # recipients can verify


def test_pages_render(make_user):
    alice = make_user("alice")
    assert alice.get("/integrity/").status_code == 200
    assert alice.get("/signatures/").status_code == 200
