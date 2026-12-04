"""Workflow and edge-case tests added after a manual review of the main user journeys.

Each block covers behaviour that the original suite did not exercise; several of
them are regression tests for bugs found during that review.
"""
import io
import sys
import time
import zipfile
from pathlib import Path

import pytest

from app.extensions import db
from app.models import AuditLog, DigitalSignature, File, FileShare, User
from app.security.key_vault import KeyVault, vault
from app.security.rate_limit import SlidingWindowLimiter
from app.security.validators import escape_like, safe_display_name
from app.services import audit_service

from .conftest import PASSWORD, login, upload


def _file(app, public_id):
    with app.app_context():
        f = db.session.execute(db.select(File).filter_by(public_id=public_id)).scalar_one()
        db.session.expunge(f)
        return f


def _events(app, event_type):
    with app.app_context():
        return db.session.execute(db.select(AuditLog).filter_by(event_type=event_type)).scalars().all()


# ------------------------------------------------------------- filenames (regression)
@pytest.mark.parametrize("raw,expected", [
    ("تقرير.txt", "تقرير.txt"),                    # Arabic/Urdu names used to be rejected
    ("résumé final.txt", "résumé final.txt"),      # accents used to be stripped
    ("../../etc/passwd.txt", "passwd.txt"),
    ("..\\..\\windows\\win.ini.txt", "win.ini.txt"),
    ("evil‮txt.exe.txt", "eviltxt.exe.txt"),   # RTL override removed
    ('a<b>c:"d|e?*.txt', "abcde.txt"),
    ("...hidden.txt", "hidden.txt"),
    (".txt", "txt"),                                 # no stem -> no extension -> rejected later
])
def test_safe_display_name(raw, expected):
    assert safe_display_name(raw) == expected


def test_unicode_filename_upload_and_download(app, make_user):
    alice = make_user("alice")
    resp, pid = upload(alice, b"salaam", "تقرير.txt")
    assert resp.status_code == 302 and _file(app, pid).original_filename == "تقرير.txt"
    dl = alice.post(f"/files/{pid}/download")
    assert dl.status_code == 200 and "filename*=UTF-8''" in dl.headers["Content-Disposition"]


# ------------------------------------------------------------- legacy text (regression)
def test_windows_1252_csv_accepted_and_previewed(app, make_user):
    alice = make_user("alice")
    content = "name,city\nJosé,Málaga\n".encode("cp1252")
    resp, pid = upload(alice, content, "export.csv")
    assert resp.status_code == 302
    preview = alice.get(f"/files/{pid}/preview")
    assert preview.data == content and "windows-1252" in preview.headers["Content-Type"]
    assert "José".encode() in alice.post(f"/files/{pid}/inspect").data


def test_binary_disguised_as_text_still_rejected(make_user):
    alice = make_user("alice")
    resp, pid = upload(alice, bytes(range(1, 32)) * 50, "fake.csv")
    assert pid is None and b"does not match" in resp.data


# ------------------------------------------------------------- missing blob (regression)
def test_missing_blob_never_crashes(app, make_user):
    alice = make_user("alice")
    _, pid = upload(alice, b"will vanish")
    alice.post(f"/signatures/{pid}/sign")
    (app.config["STORAGE_DIR"] / _file(app, pid).storage_name).unlink()
    assert b"Blob missing" in alice.get(f"/files/{pid}").data
    for method, path in [("get", f"/files/{pid}/encrypted"), ("post", f"/files/{pid}/inspect"),
                         ("post", f"/files/{pid}/download"), ("get", f"/files/{pid}/preview"),
                         ("post", f"/signatures/{pid}/sign")]:
        assert getattr(alice, method)(path).status_code == 302, path
    assert b"MODIFIED" in alice.post(f"/integrity/{pid}/verify").data
    assert b"SIGNATURE INVALID" in alice.post(f"/signatures/{pid}/verify").data
    assert alice.post(f"/files/{pid}/delete").status_code == 302  # can still clean up


# ------------------------------------------------------------- vault unlock lockout (regression)
def test_failed_unlocks_lock_account_and_sign_out(app, make_user):
    alice = make_user("alice")
    vault._entries.clear()  # server restart: vault is empty, session cookie still valid
    for _ in range(app.config["MAX_FAILED_LOGINS"] - 1):
        assert b"Incorrect password" in alice.post("/auth/unlock", data={"password": "Wrong-Password-1"}).data
    resp = alice.post("/auth/unlock", data={"password": "Wrong-Password-1"})
    assert resp.status_code == 302 and "/auth/login" in resp.location
    assert alice.get("/dashboard/").status_code == 302  # signed out
    with app.app_context():
        assert db.session.execute(db.select(User).filter_by(username="alice")).scalar_one().is_locked()
    assert _events(app, "account_locked")
    assert login(alice, "alice").status_code == 200  # still locked for the correct password


def test_successful_unlock_resets_failure_counter(app, make_user):
    alice = make_user("alice")
    vault._entries.clear()
    alice.post("/auth/unlock", data={"password": "Wrong-Password-1"})
    alice.post("/auth/unlock", data={"password": PASSWORD})
    with app.app_context():
        assert db.session.execute(db.select(User.failed_login_count).filter_by(username="alice")).scalar_one() == 0


# ------------------------------------------------------------- LIKE wildcards (regression)
def test_escape_like():
    assert escape_like("50%_a\\b") == "50\\%\\_a\\\\b"


def test_search_wildcards_are_literal(make_user):
    admin, alice = make_user("root", role="admin"), make_user("alice")
    upload(alice, b"x", "report.txt")
    alice.get("/dashboard/")  # consume the one-time upload flash message
    assert admin.get("/admin/users?q=%25").data.count(b'class="sv-avatar"') == 1  # only topbar avatar
    assert b"report.txt" not in admin.get("/admin/files?q=%25").data
    assert b"report.txt" in admin.get("/admin/files?q=repo").data
    assert b"report.txt" not in alice.get("/files/?q=_").data
    assert b"report.txt" in alice.get("/files/?q=port").data


# ------------------------------------------------------------- previews
def test_preview_policies(make_user):
    alice = make_user("alice")
    _, pdf = upload(alice, b"%PDF-1.4\n%%EOF", "doc.pdf")
    _, png = upload(alice, b"\x89PNG\r\n\x1a\n" + b"\0" * 32, "img.png")
    _, docx = upload(alice, b"PK\x03\x04" + b"\0" * 32, "doc.docx")
    pdf_csp = alice.get(f"/files/{pdf}/preview").headers["Content-Security-Policy"]
    assert "sandbox" not in pdf_csp and "default-src 'none'" in pdf_csp  # PDF viewers need no sandbox
    assert "sandbox" in alice.get(f"/files/{png}/preview").headers["Content-Security-Policy"]
    assert alice.get(f"/files/{docx}/preview").status_code == 404


# ------------------------------------------------------------- profile & keys
def test_profile_update_and_duplicate_email(app, make_user):
    alice, _ = make_user("alice"), make_user("bob")
    resp = alice.post("/profile/", data={"profile-email": "BOB@example.com", "profile-full_name": "A",
                                         "profile-submit": "1"})
    assert b"already in use" in resp.data
    resp = alice.post("/profile/", data={"profile-email": "Alice.New@Example.com", "profile-full_name": "Alice A",
                                         "profile-submit": "1"})
    assert resp.status_code == 302
    with app.app_context():
        u = db.session.execute(db.select(User).filter_by(username="alice")).scalar_one()
        assert u.email == "alice.new@example.com" and u.full_name == "Alice A"
    assert _events(app, "profile_updated")


def test_public_key_export_only(make_user):
    alice = make_user("alice")
    for kind in ("encryption", "signing"):
        pem = alice.get(f"/profile/public-key/{kind}.pem").data
        assert pem.startswith(b"-----BEGIN PUBLIC KEY-----") and b"PRIVATE" not in pem
    assert alice.get("/profile/public-key/private.pem").status_code == 302


def test_old_password_stops_working_after_change(app, make_user):
    alice = make_user("alice")
    alice.post("/profile/password", data={"pw-current_password": PASSWORD,
                                          "pw-new_password": "Fresh-Secret#88", "pw-confirm": "Fresh-Secret#88"})
    _, pid = upload(alice, b"still readable")
    vault._entries.clear()
    assert b"Incorrect password" in alice.post("/auth/unlock", data={"password": PASSWORD}).data
    alice.post("/auth/unlock", data={"password": "Fresh-Secret#88"})
    assert alice.post(f"/files/{pid}/download").data == b"still readable"


def test_logout_requires_post(make_user):
    alice = make_user("alice")
    assert alice.get("/auth/logout").status_code == 405
    assert alice.get("/dashboard/").status_code == 200


def test_api_requires_login_with_json(client):
    resp = client.get("/api/users/search?q=al")
    assert resp.status_code == 401 and resp.json["error"] == "Unauthorized"


# ------------------------------------------------------------- deletion & sharing edge cases
def test_delete_cascades_shares_and_signatures(app, make_user):
    alice, bob = make_user("alice"), make_user("bob")
    _, pid = upload(alice)
    alice.post(f"/files/{pid}/share", data={"username": "bob", "permission": "download"})
    alice.post(f"/signatures/{pid}/sign")
    alice.post(f"/files/{pid}/delete")
    with app.app_context():
        assert db.session.execute(db.select(db.func.count(FileShare.id))).scalar() == 0
        assert db.session.execute(db.select(db.func.count(DigitalSignature.id))).scalar() == 0
    assert bob.get(f"/files/{pid}").status_code == 404
    assert b"notes.txt" not in bob.get("/shared").data
    assert _events(app, "file_deleted")


def test_cannot_share_with_deactivated_user(app, make_user):
    admin, alice, _ = make_user("root", role="admin"), make_user("alice"), make_user("bob")
    with app.app_context():
        bob_id = db.session.execute(db.select(User.public_id).filter_by(username="bob")).scalar_one()
    admin.post(f"/admin/users/{bob_id}/active", data={"active": "0"})
    assert alice.get("/api/users/search?q=bo").json["users"] == []
    _, pid = upload(alice)
    alice.post(f"/files/{pid}/share", data={"username": "bob", "permission": "view"})
    with app.app_context():
        assert db.session.execute(db.select(db.func.count(FileShare.id))).scalar() == 0


def test_view_only_recipient_sees_no_owner_controls(make_user):
    alice, bob = make_user("alice"), make_user("bob")
    _, pid = upload(alice)
    alice.post(f"/files/{pid}/share", data={"username": "bob", "permission": "view"})
    page = bob.get(f"/files/{pid}").data
    assert b"Decrypt &amp; download" not in page and b'id="sharing"' not in page and b"Sign file" not in page
    assert b"Shared by alice" in page


def test_revoke_from_shared_page_and_resharing_same_permission(app, make_user):
    alice, _ = make_user("alice"), make_user("bob")
    _, pid = upload(alice)
    alice.post(f"/files/{pid}/share", data={"username": "bob", "permission": "view"})
    resp = alice.post(f"/files/{pid}/share", data={"username": "bob", "permission": "view"}, follow_redirects=True)
    assert b"Already shared" in resp.data
    with app.app_context():
        sid = db.session.execute(db.select(FileShare.id)).scalar_one()
    resp = alice.post(f"/shares/{sid}/revoke", data={"back": "shared"})
    assert "tab=by-me" in resp.location
    assert alice.post(f"/shares/{sid}/revoke").status_code == 302  # second revoke is a no-op warning


def test_signature_export_command_quotes_filenames(make_user):
    alice = make_user("alice")
    _, pid = upload(alice, b"x", "my contract.txt")
    alice.post(f"/signatures/{pid}/sign")
    meta = zipfile.ZipFile(io.BytesIO(alice.get(f"/signatures/{pid}/export").data)).read("signature.json")
    assert b"'my contract.txt'" in meta


# ------------------------------------------------------------- logs
def test_log_filters_and_pagination(make_user):
    admin, alice = make_user("root", role="admin"), make_user("alice")
    for _ in range(30):
        upload(alice, b"x")
    assert admin.get("/logs/?page=2").status_code == 200
    assert admin.get("/logs/?page=999").status_code == 200
    assert admin.get("/logs/?page=abc").status_code == 200
    data = admin.get("/logs/?event=file_uploaded&status=success&severity=info&range=24h&user=ali").data
    assert b"File uploaded" in data and b"Registration" not in data.split(b"<tbody>")[1]
    # a regular user cannot widen scope or filter by other users
    rows = alice.get("/logs/?scope=all&user=root").data.split(b"<tbody>")[1].split(b"</tbody>")[0]
    assert b"File uploaded" in rows and b"root" not in rows


def test_audit_chain_detects_deleted_entry(app, make_user):
    make_user("alice")
    with app.app_context():
        db.session.execute(db.text("DROP TRIGGER audit_logs_no_delete"))
        db.session.execute(db.text("DELETE FROM audit_logs WHERE id = 2"))
        db.session.commit()
        result = audit_service.verify_chain()
        assert not result["valid"] and result["broken_id"] == 3 and "removed" in result["reason"]


# ------------------------------------------------------------- dashboards
def test_dashboard_chart_data_matches_activity(make_user):
    alice = make_user("alice")
    upload(alice, b"a")
    upload(alice, b"b")
    page = alice.get("/dashboard/").data.decode()
    import json
    import re
    chart = json.loads(re.search(r'id="chart-data">(.*?)</script>', page, re.S).group(1))
    series = {s["name"]: s["data"] for s in chart["series"]}
    assert [s["name"] for s in chart["series"]] == ["Uploads", "Decryptions", "Verifications"]  # stable order
    assert series["Uploads"][-1] == 2 and len(chart["labels"]) == 14
    assert chart["types"] == [{"label": ".txt", "count": 2, "bytes": 2}]


# ------------------------------------------------------------- in-memory security helpers
def test_key_vault_isolation_and_expiry():
    kv = KeyVault()
    token, key = kv.put("user-a", {"enc": b"der-bytes"}, ttl_seconds=60)
    assert kv.get(token, key, "user-a", 60) == {"enc": b"der-bytes"}
    assert kv.get(token, key, "user-b", 60) is None        # token bound to its user
    assert kv.get(token, b"\0" * 32, "user-a", 60) is None  # wrong cookie half
    kv.drop_user("user-a")
    assert kv.get(token, key, "user-a", 60) is None
    token, key = kv.put("user-a", {"enc": b"x"}, ttl_seconds=0)
    time.sleep(0.01)
    assert kv.get(token, key, "user-a", 60) is None         # expired


def test_rate_limiter_window():
    limiter = SlidingWindowLimiter()
    for _ in range(3):
        limiter.hit("k", window=1)
    assert limiter.is_limited("k", limit=3, window=1)
    assert not limiter.is_limited("other", limit=3, window=1)
    time.sleep(1.05)
    assert not limiter.is_limited("k", limit=3, window=1)


# ------------------------------------------------------------- CLI & demo script
def test_seed_demo_and_create_admin(app, monkeypatch):
    import re
    runner = app.test_cli_runner()
    monkeypatch.setenv("SECUREVAULT_DEMO_ALICE_PASSWORD", "Rabbit-Hole#2026")
    out = runner.invoke(args=["seed-demo"]).output
    assert "alice uploaded confidential-report.txt" in out
    assert "Rabbit-Hole#2026   (from $SECUREVAULT_DEMO_ALICE_PASSWORD)" in out
    bob_password = re.search(r"bob\s+password: (\S+)\s+\(randomly generated\)", out).group(1)
    # generated passwords are random and satisfy the password policy
    import click
    from app.cli import demo_password
    from app.security.passwords import password_problems
    assert not password_problems(bob_password, "bob") and demo_password("bob")[0] != demo_password("bob")[0]
    monkeypatch.setenv("SECUREVAULT_DEMO_BOB_PASSWORD", "weak")
    with pytest.raises(click.ClickException):
        demo_password("bob")
    monkeypatch.delenv("SECUREVAULT_DEMO_BOB_PASSWORD")
    assert "already exists" in runner.invoke(args=["seed-demo"]).output  # idempotent
    with app.app_context():
        assert db.session.execute(db.select(db.func.count(File.id))).scalar() == 2
        assert audit_service.verify_chain()["valid"]
    c = app.test_client()
    assert login(c, "bob", bob_password).status_code == 302
    assert login(app.test_client(), "alice", "Rabbit-Hole#2026").status_code == 302
    assert b"confidential-report.txt" in c.get("/shared").data
    result = runner.invoke(args=["create-admin", "--username", "ops", "--email", "ops@example.com",
                                 "--password", "Night-Shift#2026"])
    assert result.exit_code == 0, result.output
    with app.app_context():
        ops = db.session.execute(db.select(User).filter_by(username="ops")).scalar_one()
        assert ops.is_admin and ops.has_keys
    bad = runner.invoke(args=["create-admin", "--username", "ops2", "--email", "x@example.com", "--password", "weak"])
    assert bad.exit_code != 0


def test_tamper_demo_script_toggles(app, make_user, monkeypatch, capsys):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
    import tamper_demo
    monkeypatch.setattr(tamper_demo, "create_app", lambda: app)
    alice = make_user("alice")
    _, pid = upload(alice, b"tamper me")
    monkeypatch.setattr(sys, "argv", ["tamper_demo.py"])
    assert tamper_demo.main() == 0 and pid in capsys.readouterr().out
    monkeypatch.setattr(sys, "argv", ["tamper_demo.py", pid])
    tamper_demo.main()
    assert b"MODIFIED" in alice.post(f"/integrity/{pid}/verify").data
    tamper_demo.main()
    assert b"INTACT" in alice.post(f"/integrity/{pid}/verify").data
    monkeypatch.setattr(sys, "argv", ["tamper_demo.py", "nope"])
    assert tamper_demo.main() == 1

