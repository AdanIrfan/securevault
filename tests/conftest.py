import io

import pytest

from app import create_app
from app.extensions import db
from app.security.key_vault import vault
from app.security.rate_limit import login_limiter

PASSWORD = "Correct-Horse-9!"


@pytest.fixture()
def app(tmp_path):
    app = create_app("testing", {"STORAGE_DIR": tmp_path / "storage"})
    (tmp_path / "storage").mkdir(exist_ok=True)
    login_limiter.reset()
    vault._entries.clear()
    yield app
    with app.app_context():
        db.session.remove()
        db.drop_all()
    vault._entries.clear()


@pytest.fixture()
def client(app):
    return app.test_client()


def register(client, username, password=PASSWORD, email=None):
    return client.post("/auth/register", data={
        "username": username, "email": email or f"{username}@example.com",
        "password": password, "confirm": password, "agree": "y"})


def login(client, username, password=PASSWORD):
    return client.post("/auth/login", data={"username": username, "password": password})


def logout(client):
    return client.post("/auth/logout")


def upload(client, content=b"hello secure world\n", name="notes.txt", description=""):
    resp = client.post("/files/upload", data={"file": (io.BytesIO(content), name), "description": description},
                       content_type="multipart/form-data")
    public_id = resp.location.rsplit("/", 1)[-1] if resp.status_code == 302 else None
    return resp, public_id


@pytest.fixture()
def make_user(app):
    """Factory returning a logged-in test client for a new user."""
    def _make(username, role="user"):
        c = app.test_client()
        assert register(c, username).status_code == 302
        if role == "admin":
            from app.models import User
            with app.app_context():
                u = db.session.execute(db.select(User).filter_by(username=username)).scalar_one()
                u.role = "admin"
                db.session.commit()
        return c
    return _make


def tamper_blob(app, public_id, offset=None):
    from app.models import File
    with app.app_context():
        f = db.session.execute(db.select(File).filter_by(public_id=public_id)).scalar_one()
        path = app.config["STORAGE_DIR"] / f.storage_name
    data = bytearray(path.read_bytes())
    data[len(data) // 2 if offset is None else offset] ^= 0x01
    path.write_bytes(bytes(data))
    return path
