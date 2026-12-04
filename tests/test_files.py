"""Encrypted upload/download, validation and storage safety."""
import io

import pytest

from app.extensions import db
from app.models import File, FileKey
from app.security.validators import safe_storage_path

from .conftest import tamper_blob, upload

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64


def _file(app, public_id):
    with app.app_context():
        f = db.session.execute(db.select(File).filter_by(public_id=public_id)).scalar_one()
        db.session.expunge(f)
        return f


def test_upload_encrypts_file_at_rest(app, make_user):
    alice = make_user("alice")
    content = b"TOP SECRET: launch codes 0000\n" * 10
    resp, pid = upload(alice, content)
    assert resp.status_code == 302 and pid
    f = _file(app, pid)
    blob = (app.config["STORAGE_DIR"] / f.storage_name).read_bytes()
    assert b"TOP SECRET" not in blob                      # ciphertext only on disk
    assert len(blob) == len(content) + 16                 # GCM tag appended
    assert f.algorithm == "AES-256-GCM" and len(f.nonce) == 12
    assert f.sha256 == __import__("hashlib").sha256(content).hexdigest()
    with app.app_context():
        keys = db.session.execute(db.select(FileKey).filter_by(file_id=f.id)).scalars().all()
        assert len(keys) == 1 and len(keys[0].wrapped_key) == 256  # RSA-2048 OAEP block (tests)
        assert keys[0].algorithm == "RSA-OAEP-SHA256"


def test_unique_keys_and_nonces_per_file(app, make_user):
    alice = make_user("alice")
    _, a = upload(alice, b"same content")
    _, b = upload(alice, b"same content")
    fa, fb = _file(app, a), _file(app, b)
    assert fa.nonce != fb.nonce
    blob_a = (app.config["STORAGE_DIR"] / fa.storage_name).read_bytes()
    blob_b = (app.config["STORAGE_DIR"] / fb.storage_name).read_bytes()
    assert blob_a != blob_b  # same plaintext, different keys -> different ciphertext


def test_download_decrypts_original(app, make_user):
    alice = make_user("alice")
    _, pid = upload(alice, b"round trip bytes", "report.txt")
    resp = alice.post(f"/files/{pid}/download")
    assert resp.status_code == 200 and resp.data == b"round trip bytes"
    assert "attachment" in resp.headers["Content-Disposition"] and "report.txt" in resp.headers["Content-Disposition"]
    assert resp.headers["Cache-Control"] == "no-store"
    assert _file(app, pid).download_count == 1


def test_download_of_tampered_file_is_refused(app, make_user):
    alice = make_user("alice")
    _, pid = upload(alice, b"original content here")
    tamper_blob(app, pid)
    resp = alice.post(f"/files/{pid}/download")
    assert resp.status_code == 302 and resp.location.endswith(pid)
    assert _file(app, pid).last_verified_ok is False


def test_pages_render(make_user):
    alice = make_user("alice")
    _, pid = upload(alice)
    for path in ["/files/", "/files/upload", f"/files/{pid}", "/files/?q=notes&sort=name", "/dashboard/"]:
        assert alice.get(path).status_code == 200, path
    resp = alice.post(f"/files/{pid}/inspect")
    assert resp.status_code == 200 and b"entropy" in resp.data and b"hello secure world" in resp.data


def test_encrypted_blob_export_is_ciphertext(app, make_user):
    alice = make_user("alice")
    _, pid = upload(alice, b"plaintext marker 123")
    resp = alice.get(f"/files/{pid}/encrypted")
    assert resp.status_code == 200 and b"plaintext marker" not in resp.data


@pytest.mark.parametrize("content,name,reason", [
    (b"MZ\x90\x00", "virus.exe", b"not allowed"),
    (b"<script>alert(1)</script>", "page.html", b"not allowed"),
    (b"not really a pdf", "fake.pdf", b"does not match"),
    (b"\x00\x01\x02binary", "fake.txt", b"does not match"),
    (b"", "empty.txt", b"empty"),
    (b"data", "noextension", b"extension"),
])
def test_invalid_uploads_rejected(app, make_user, content, name, reason):
    alice = make_user("alice")
    resp, pid = upload(alice, content, name)
    assert resp.status_code == 200 and pid is None
    assert reason in resp.data
    with app.app_context():
        assert db.session.execute(db.select(db.func.count(File.id))).scalar() == 0


def test_valid_binary_types_accepted(make_user):
    alice = make_user("alice")
    resp, pid = upload(alice, PNG, "image.png")
    assert resp.status_code == 302
    preview = alice.get(f"/files/{pid}/preview")
    assert preview.status_code == 200 and preview.mimetype == "image/png"
    assert "sandbox" in preview.headers["Content-Security-Policy"]


def test_text_preview_served_as_plain_text(make_user):
    alice = make_user("alice")
    _, pid = upload(alice, b"<b>not html</b>", "note.md")
    resp = alice.get(f"/files/{pid}/preview")
    assert resp.mimetype == "text/plain"


def test_file_size_limit(app, make_user):
    app.config["MAX_UPLOAD_MB"] = 1
    alice = make_user("alice")
    resp, pid = upload(alice, b"a" * (1024 * 1024 + 10), "big.txt")
    assert pid is None and b"exceeds" in resp.data
    app.config["MAX_CONTENT_LENGTH"] = 1024
    resp, pid = upload(alice, b"a" * 5000, "big.txt")
    assert resp.status_code == 413


def test_path_traversal_filename_sanitised(app, make_user):
    alice = make_user("alice")
    _, pid = upload(alice, b"data", "../../etc/passwd.txt")
    f = _file(app, pid)
    assert "/" not in f.original_filename and ".." not in f.original_filename
    assert f.original_filename == "passwd.txt"


def test_storage_path_guard(tmp_path):
    assert safe_storage_path(tmp_path, "a" * 32 + ".enc").parent == tmp_path.resolve()
    for bad in ["../secret.enc", "/etc/passwd", "x" * 32 + ".enc", "a" * 32 + ".txt", ""]:
        with pytest.raises(ValueError):
            safe_storage_path(tmp_path, bad)


def test_delete_removes_blob_and_keys(app, make_user):
    alice = make_user("alice")
    _, pid = upload(alice)
    f = _file(app, pid)
    path = app.config["STORAGE_DIR"] / f.storage_name
    assert path.exists()
    assert alice.post(f"/files/{pid}/delete").status_code == 302
    assert not path.exists()
    with app.app_context():
        assert db.session.execute(db.select(db.func.count(FileKey.id))).scalar() == 0
    assert alice.get(f"/files/{pid}").status_code == 404


def test_unknown_file_404(make_user):
    alice = make_user("alice")
    assert alice.get("/files/" + "f" * 32).status_code == 404


def test_upload_form_missing_file(make_user):
    alice = make_user("alice")
    resp = alice.post("/files/upload", data={"file": (io.BytesIO(b""), "")}, content_type="multipart/form-data")
    assert resp.status_code == 200
