"""Authentication, password hashing, lockout, sessions and key protection."""
from app.extensions import db
from app.models import AuditLog, User
from app.security import passwords
from app.security.key_vault import vault

from .conftest import PASSWORD, login, logout, register


def _user(app, username):
    with app.app_context():
        return db.session.execute(db.select(User).filter_by(username=username)).scalar_one()


def _events(app, event_type):
    with app.app_context():
        return db.session.execute(db.select(AuditLog).filter_by(event_type=event_type)).scalars().all()


def test_password_hashing_argon2id(app):
    with app.app_context():
        h = passwords.hash_password("S3cure-Passw0rd")
        assert h.startswith("$argon2id$")
        assert "S3cure-Passw0rd" not in h
        assert passwords.verify_password(h, "S3cure-Passw0rd")
        assert not passwords.verify_password(h, "s3cure-passw0rd")
        assert passwords.hash_password("same") != passwords.hash_password("same")  # random salt


def test_password_policy():
    assert passwords.password_problems("Tr0ub4dor&3xyz") == []
    assert passwords.password_problems("short1A")
    assert passwords.password_problems("alllowercaseletters")  # one class only
    assert passwords.password_problems("MyPassword123!")  # contains 'password'
    assert passwords.password_problems("aliceRocks#2026", "alice")  # contains username


def test_register_creates_hashed_user_with_protected_keys(app, client):
    resp = register(client, "alice")
    assert resp.status_code == 302 and resp.location.endswith("/dashboard/")
    u = _user(app, "alice")
    assert u.password_hash.startswith("$argon2id$") and PASSWORD not in u.password_hash
    assert u.enc_public_key.startswith("-----BEGIN PUBLIC KEY-----")
    assert u.sign_public_key != u.enc_public_key  # separate key pairs
    assert b"PRIVATE KEY" not in u.enc_private_key_sealed
    assert u.key_salt and len(u.key_salt) == 16
    assert _events(app, "user_registered") and _events(app, "keys_generated")


def test_register_rejects_duplicates_and_weak_passwords(app, client):
    register(client, "alice")
    logout(client)
    resp = register(client, "alice", email="other@example.com")
    assert resp.status_code == 200 and b"already registered" in resp.data
    resp = register(client, "carol", password="weakpass")
    assert resp.status_code == 200
    with app.app_context():
        assert db.session.execute(db.select(User).filter_by(username="carol")).scalar_one_or_none() is None


def test_login_logout_flow(app, client):
    register(client, "alice")
    logout(client)
    assert client.get("/dashboard/").status_code == 302  # protected after logout
    resp = login(client, "alice")
    assert resp.status_code == 302
    assert client.get("/dashboard/").status_code == 200
    assert _events(app, "login_success")
    logout(client)
    assert len(vault) == 0  # keys erased from memory on logout


def test_login_with_email(app, client):
    register(client, "alice")
    logout(client)
    assert login(client, "alice@example.com").status_code == 302


def test_wrong_password_generic_message(app, client):
    register(client, "alice")
    logout(client)
    resp = login(client, "alice", "Wrong-Password-1")
    assert resp.status_code == 200
    assert b"Invalid username or password" in resp.data
    resp = login(client, "nobody", "Wrong-Password-1")
    assert b"Invalid username or password" in resp.data
    assert len(_events(app, "login_failed")) == 2


def test_account_lockout(app, client):
    register(client, "alice")
    logout(client)
    for _ in range(app.config["MAX_FAILED_LOGINS"]):
        login(client, "alice", "Wrong-Password-1")
    assert _user(app, "alice").is_locked()
    assert _events(app, "account_locked")
    resp = login(client, "alice")  # correct password is still refused while locked
    assert resp.status_code == 200 and client.get("/dashboard/").status_code == 302


def test_ip_rate_limit(app, client):
    app.config["LOGIN_RATE_LIMIT"] = 3
    for _ in range(3):
        login(client, "ghost", "Wrong-Password-1")
    assert login(client, "ghost", "Wrong-Password-1").status_code == 429


def test_protected_routes_require_login(client):
    for path in ["/dashboard/", "/files/", "/files/upload", "/shared", "/integrity/",
                 "/signatures/", "/logs/", "/profile/", "/admin/"]:
        resp = client.get(path)
        assert resp.status_code == 302 and "/auth/login" in resp.location, path


def test_open_redirect_blocked(client):
    register(client, "alice")
    logout(client)
    resp = client.post("/auth/login?next=https://evil.example/", data={"username": "alice", "password": PASSWORD})
    assert resp.location.endswith("/dashboard/")
    logout(client)
    resp = client.post("/auth/login?next=/files/", data={"username": "alice", "password": PASSWORD})
    assert resp.location.endswith("/files/")


def test_session_cookie_flags(app, client):
    resp = register(client, "alice")
    cookie = resp.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_vault_unlock_after_restart(app, client):
    register(client, "alice")
    vault._entries.clear()  # simulates a server restart
    resp = client.get("/files/" + "0" * 32 + "/preview")  # any crypto route needs unlocked keys
    assert resp.status_code == 302 and "/auth/unlock" in resp.location
    resp = client.get("/auth/unlock")
    assert resp.status_code == 200
    resp = client.post("/auth/unlock", data={"password": "Wrong-Password-1"})
    assert b"Incorrect password" in resp.data
    resp = client.post("/auth/unlock", data={"password": PASSWORD})
    assert resp.status_code == 302 and len(vault) == 1


def test_password_change_reseals_keys(app, client):
    register(client, "alice")
    before = _user(app, "alice")
    resp = client.post("/profile/password", data={
        "pw-current_password": PASSWORD, "pw-new_password": "Brand-New-Pass#7", "pw-confirm": "Brand-New-Pass#7"})
    assert resp.status_code == 302
    after = _user(app, "alice")
    assert after.key_salt != before.key_salt
    assert after.enc_private_key_sealed != before.enc_private_key_sealed
    assert after.enc_public_key == before.enc_public_key  # same key pair, new protection
    logout(client)
    assert login(client, "alice", PASSWORD).status_code == 200
    assert login(client, "alice", "Brand-New-Pass#7").status_code == 302


def test_password_change_wrong_current(app, client):
    register(client, "alice")
    client.post("/profile/password", data={
        "pw-current_password": "Wrong-Password-1", "pw-new_password": "Brand-New-Pass#7", "pw-confirm": "Brand-New-Pass#7"})
    logout(client)
    assert login(client, "alice", PASSWORD).status_code == 302
