"""Sharing, revocation and access control between accounts."""
from app.extensions import db
from app.models import FileKey, FileShare

from .conftest import upload


def _share_id(app):
    with app.app_context():
        return db.session.execute(db.select(FileShare.id)).scalar_one()


def _key_count(app):
    with app.app_context():
        return db.session.execute(db.select(db.func.count(FileKey.id))).scalar()


def test_share_with_download_permission(app, make_user):
    alice, bob = make_user("alice"), make_user("bob")
    _, pid = upload(alice, b"for bob's eyes")
    assert bob.get(f"/files/{pid}").status_code == 403
    resp = alice.post(f"/files/{pid}/share", data={"username": "bob", "permission": "download"})
    assert resp.status_code == 302
    assert _key_count(app) == 2  # owner + bob each hold their own wrapped key
    assert bob.post(f"/files/{pid}/download").data == b"for bob's eyes"
    assert b"for bob" in bob.get("/shared").data or bob.get("/shared").status_code == 200


def test_wrapped_keys_differ_per_user(app, make_user):
    alice, _ = make_user("alice"), make_user("bob")
    _, pid = upload(alice)
    alice.post(f"/files/{pid}/share", data={"username": "bob", "permission": "view"})
    with app.app_context():
        wrapped = [k.wrapped_key for k in db.session.execute(db.select(FileKey)).scalars()]
    assert len(set(wrapped)) == 2


def test_view_permission_cannot_download(make_user):
    alice, bob = make_user("alice"), make_user("bob")
    _, pid = upload(alice, b"view only")
    alice.post(f"/files/{pid}/share", data={"username": "bob", "permission": "view"})
    assert bob.get(f"/files/{pid}").status_code == 200
    assert bob.get(f"/files/{pid}/preview").data == b"view only"
    assert bob.post(f"/files/{pid}/download").status_code == 403


def test_change_permission(app, make_user):
    alice, bob = make_user("alice"), make_user("bob")
    _, pid = upload(alice, b"upgradable")
    alice.post(f"/files/{pid}/share", data={"username": "bob", "permission": "view"})
    alice.post(f"/shares/{_share_id(app)}/permission", data={"permission": "download"})
    assert bob.post(f"/files/{pid}/download").status_code == 200


def test_revoke_access(app, make_user):
    alice, bob = make_user("alice"), make_user("bob")
    _, pid = upload(alice, b"temporary")
    alice.post(f"/files/{pid}/share", data={"username": "bob", "permission": "download"})
    sid = _share_id(app)
    assert alice.post(f"/shares/{sid}/revoke").status_code == 302
    assert _key_count(app) == 1  # bob's wrapped key destroyed
    assert bob.get(f"/files/{pid}").status_code == 403
    assert bob.post(f"/files/{pid}/download").status_code == 403
    with app.app_context():
        share = db.session.get(FileShare, sid)
        assert share.revoked_at is not None  # history retained
    # re-sharing creates a new grant
    alice.post(f"/files/{pid}/share", data={"username": "bob", "permission": "view"})
    with app.app_context():
        assert db.session.execute(db.select(db.func.count(FileShare.id))).scalar() == 2


def test_unauthorized_user_blocked_everywhere(app, make_user):
    alice, mallory = make_user("alice"), make_user("mallory")
    _, pid = upload(alice)
    for method, path in [("get", f"/files/{pid}"), ("post", f"/files/{pid}/download"),
                         ("get", f"/files/{pid}/preview"), ("get", f"/files/{pid}/encrypted"),
                         ("post", f"/files/{pid}/inspect"), ("post", f"/files/{pid}/delete"),
                         ("post", f"/files/{pid}/share"), ("post", f"/integrity/{pid}/verify"),
                         ("post", f"/signatures/{pid}/sign"), ("get", f"/signatures/{pid}/export")]:
        assert getattr(mallory, method)(path).status_code in (403, 404), path
    from app.models import AuditLog
    with app.app_context():
        assert db.session.execute(db.select(db.func.count(AuditLog.id))
                                  .filter_by(event_type="unauthorized_access")).scalar() >= 8


def test_non_owner_cannot_manage_shares(app, make_user):
    alice, bob, mallory = make_user("alice"), make_user("bob"), make_user("mallory")
    _, pid = upload(alice)
    alice.post(f"/files/{pid}/share", data={"username": "bob", "permission": "view"})
    sid = _share_id(app)
    assert mallory.post(f"/shares/{sid}/revoke").status_code == 403
    assert bob.post(f"/shares/{sid}/permission", data={"permission": "download"}).status_code == 403
    assert bob.post(f"/files/{pid}/share", data={"username": "mallory", "permission": "view"}).status_code == 403


def test_share_validation(app, make_user):
    alice = make_user("alice")
    _, pid = upload(alice)
    for data in [{"username": "nobody", "permission": "view"}, {"username": "alice", "permission": "view"}]:
        alice.post(f"/files/{pid}/share", data=data)
    make_user("bob")
    alice.post(f"/files/{pid}/share", data={"username": "bob", "permission": "admin"})
    with app.app_context():
        assert db.session.execute(db.select(db.func.count(FileShare.id))).scalar() == 0


def test_user_search_api(make_user):
    alice = make_user("alice")
    make_user("bob")
    make_user("bobby")
    users = alice.get("/api/users/search?q=bo").json["users"]
    assert {u["username"] for u in users} == {"bob", "bobby"}
    assert alice.get("/api/users/search?q=%").json["users"] == []  # LIKE wildcard escaped
    assert alice.get("/api/users/search?q=al").json["users"] == []  # self excluded


def test_shared_pages(make_user):
    alice, bob = make_user("alice"), make_user("bob")
    _, pid = upload(alice)
    alice.post(f"/files/{pid}/share", data={"username": "bob", "permission": "view"})
    assert b"notes.txt" in bob.get("/shared").data
    assert b"bob" in alice.get("/shared?tab=by-me").data
