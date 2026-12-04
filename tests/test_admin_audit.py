"""RBAC, admin management, audit log immutability and HTTP security."""
import pytest
from sqlalchemy.exc import IntegrityError

from app import create_app
from app.extensions import db
from app.models import AuditLog, User
from app.models.audit import AuditLogImmutableError
from app.services import audit_service

from .conftest import PASSWORD, login, upload


def _public_id(app, username):
    with app.app_context():
        return db.session.execute(db.select(User.public_id).filter_by(username=username)).scalar_one()


def test_admin_pages_require_admin(make_user):
    bob = make_user("bob")
    for path in ["/admin/", "/admin/users", "/admin/files", "/logs/export.csv"]:
        assert bob.get(path).status_code == 403, path
    assert bob.post("/logs/verify-chain").status_code == 403


def test_admin_can_view_everything_but_not_decrypt(make_user):
    admin, alice = make_user("root", role="admin"), make_user("alice")
    _, pid = upload(alice, b"private to alice")
    for path in ["/admin/", "/admin/users", "/admin/files", "/logs/?scope=all"]:
        assert admin.get(path).status_code == 200, path
    assert b"notes.txt" in admin.get("/admin/files").data
    assert admin.get(f"/files/{pid}").status_code == 403
    assert admin.post(f"/files/{pid}/download").status_code == 403


def test_admin_deactivate_and_reactivate(app, make_user):
    admin, bob = make_user("root", role="admin"), make_user("bob")
    bob_id = _public_id(app, "bob")
    admin.post(f"/admin/users/{bob_id}/active", data={"active": "0"})
    assert bob.get("/dashboard/").status_code == 302  # session ends immediately
    assert b"deactivated" in login(bob, "bob").data
    admin.post(f"/admin/users/{bob_id}/active", data={"active": "1"})
    assert login(bob, "bob").status_code == 302


def test_admin_unlock_and_role_change(app, make_user):
    admin, _ = make_user("root", role="admin"), make_user("bob")
    anon = app.test_client()
    for _ in range(app.config["MAX_FAILED_LOGINS"]):
        login(anon, "bob", "Wrong-Password-1")
    bob_id = _public_id(app, "bob")
    admin.post(f"/admin/users/{bob_id}/unlock")
    assert login(anon, "bob").status_code == 302
    admin.post(f"/admin/users/{bob_id}/role", data={"role": "admin"})
    assert anon.get("/admin/").status_code == 200
    assert admin.post(f"/admin/users/{bob_id}/role", data={"role": "superuser"}).status_code == 302
    with app.app_context():
        assert db.session.execute(db.select(User.role).filter_by(username="bob")).scalar_one() == "admin"


def test_admin_cannot_modify_self(app, make_user):
    admin = make_user("root", role="admin")
    admin.post(f"/admin/users/{_public_id(app, 'root')}/active", data={"active": "0"})
    assert admin.get("/admin/").status_code == 200


def test_regular_user_cannot_escalate(app, make_user):
    bob = make_user("bob")
    assert bob.post(f"/admin/users/{_public_id(app, 'bob')}/role", data={"role": "admin"}).status_code == 403
    with app.app_context():
        assert db.session.execute(db.select(User.role).filter_by(username="bob")).scalar_one() == "user"
        assert db.session.execute(db.select(db.func.count(AuditLog.id))
                                  .filter_by(event_type="unauthorized_access")).scalar() == 1


def test_users_see_only_their_own_logs(make_user):
    alice, bob = make_user("alice"), make_user("bob")
    upload(alice, b"x", "alice-secret-name.txt")
    assert b"alice-secret-name" not in bob.get("/logs/?scope=all").data
    assert b"alice-secret-name" in alice.get("/logs/").data


def test_audit_log_records_and_chain_is_valid(app, make_user):
    alice = make_user("alice")
    _, pid = upload(alice)
    alice.post(f"/files/{pid}/download")
    with app.app_context():
        events = {e for (e,) in db.session.execute(db.select(AuditLog.event_type)).all()}
        assert {"user_registered", "keys_generated", "login_success", "file_uploaded",
                "file_encrypted", "file_decrypted", "file_downloaded"} <= events
        assert audit_service.verify_chain()["valid"]


def test_audit_log_is_append_only(app, make_user):
    make_user("alice")
    with app.app_context():
        entry = db.session.execute(db.select(AuditLog)).scalars().first()
        entry.details = "forged"
        with pytest.raises(AuditLogImmutableError):
            db.session.commit()
        db.session.rollback()
        with pytest.raises(AuditLogImmutableError):
            db.session.delete(db.session.execute(db.select(AuditLog)).scalars().first())
            db.session.commit()
        db.session.rollback()
        with pytest.raises(IntegrityError):  # SQLite trigger blocks raw SQL too
            db.session.execute(db.text("DELETE FROM audit_logs"))
        db.session.rollback()


def test_audit_chain_detects_tampering(app, make_user):
    make_user("alice")
    with app.app_context():
        # Simulate an attacker with direct DB access who bypasses the triggers.
        db.session.execute(db.text("DROP TRIGGER audit_logs_no_update"))
        db.session.execute(db.text("UPDATE audit_logs SET details = 'nothing happened' WHERE id = 2"))
        db.session.commit()
        result = audit_service.verify_chain()
        assert not result["valid"] and result["broken_id"] == 2


def test_admin_chain_verify_and_export(make_user):
    admin = make_user("root", role="admin")
    assert b"Hash chain intact" in admin.post("/logs/verify-chain").data
    csv = admin.get("/logs/export.csv")
    assert csv.mimetype == "text/csv" and b"entry_hash" in csv.data


def test_csv_formula_injection_neutralised(app, make_user):
    admin = make_user("root", role="admin")
    login(app.test_client(), "=HYPERLINK(evil)", "Wrong-Password-1")
    assert b"'=HYPERLINK" in admin.get("/logs/export.csv").data


def test_dashboards_show_real_counts(app, make_user):
    admin, alice = make_user("root", role="admin"), make_user("alice")
    upload(alice)
    login(app.test_client(), "alice", "Wrong-Password-1")
    data = admin.get("/admin/").data
    assert b"Registered users" in data and b'class="stat-value">2<' in data
    assert alice.get("/dashboard/").status_code == 200


def test_security_headers(client):
    resp = client.get("/")
    assert "default-src 'self'" in resp.headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"


def test_csrf_enforced_when_enabled(tmp_path):
    app = create_app("testing", {"WTF_CSRF_ENABLED": True, "STORAGE_DIR": tmp_path})
    c = app.test_client()
    resp = c.post("/auth/login", data={"username": "x", "password": PASSWORD})
    assert resp.status_code == 400 and b"Security token" in resp.data


def test_error_pages(client):
    resp = client.get("/does-not-exist")
    assert resp.status_code == 404 and b"Not found" in resp.data
