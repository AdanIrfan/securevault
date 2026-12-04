"""Flask CLI commands:  flask --app run <command>"""
import io
import os
import secrets

import click
from werkzeug.datastructures import FileStorage

from .extensions import db
from .models.user import ROLE_ADMIN, User

DEMO_USERS = [
    # username, email, role, full name  (passwords are never hardcoded; see demo_password)
    ("admin", "admin@securevault.local", ROLE_ADMIN, "Security Administrator"),
    ("alice", "alice@securevault.local", "user", "Alice Ahmed"),
    ("bob", "bob@securevault.local", "user", "Bob Khan"),
]


def demo_password(username: str) -> tuple[str, str]:
    """Return (password, source) for a demo account.

    Uses SECUREVAULT_DEMO_<USERNAME>_PASSWORD if set (it must satisfy the password
    policy); otherwise generates a random password with the OS CSPRNG. Passwords are
    printed once by seed-demo and never written to disk or the repository.
    """
    from .security.passwords import password_problems
    env_name = f"SECUREVAULT_DEMO_{username.upper()}_PASSWORD"
    supplied = os.environ.get(env_name)
    if supplied:
        problems = password_problems(supplied, username)
        if problems:
            raise click.ClickException(f"{env_name} is too weak: {' '.join(problems)}")
        return supplied, f"from ${env_name}"
    while True:
        candidate = f"{secrets.token_urlsafe(12)}#{secrets.randbelow(90) + 10}aZ"
        if not password_problems(candidate, username):
            return candidate, "randomly generated"

SAMPLE_REPORT = b"""SecureVault demonstration document
==================================

Project: Information Security semester project
Classification: CONFIDENTIAL

This file was encrypted with AES-256-GCM before being written to disk.
Its SHA-256 hash was recorded at upload, and it was digitally signed by
its owner with RSA-PSS (SHA-256).

Try changing a single character in a downloaded copy and verifying it
on the Integrity or Digital Signatures page.
"""

SAMPLE_CSV = b"""student_id,course,grade
2023-BSCS-001,Information Security,A
2023-BSCS-002,Information Security,A-
2023-BSCS-003,Information Security,B+
"""


def register_cli(app):
    @app.cli.command("create-admin")
    @click.option("--username", prompt=True)
    @click.option("--email", prompt=True)
    @click.password_option()
    def create_admin(username, email, password):
        """Create an administrator account (keys are generated immediately)."""
        from .services import auth_service, key_service
        try:
            user = auth_service.register_user(username, email, password, role=ROLE_ADMIN)
        except auth_service.RegistrationError as exc:
            raise click.ClickException(str(exc))
        key_service.generate_user_keys(user, password)
        click.echo(f"Admin '{user.username}' created.")

    @app.cli.command("seed-demo")
    def seed_demo():
        """Create demo accounts (admin, alice, bob) with sample encrypted, signed and shared files."""
        from .services import auth_service, file_service, key_service, share_service, signature_service
        created = {}
        for username, email, role, name in DEMO_USERS:
            existing = db.session.execute(db.select(User).filter_by(username=username)).scalar_one_or_none()
            if existing:
                click.echo(f"- {username} already exists, skipping (its password is unchanged)")
                continue
            password, source = demo_password(username)
            user = auth_service.register_user(username, email, password, name, role=role)
            created[username] = (user, key_service.generate_user_keys(user, password))
            click.echo(f"+ {role:<5} {username:<6} password: {password}   ({source})")

        if "alice" in created and "bob" in created:
            alice, alice_keys = created["alice"]
            report = file_service.upload_file(
                alice, FileStorage(io.BytesIO(SAMPLE_REPORT), filename="confidential-report.txt"),
                "Sample confidential report (signed, shared with bob for download)")
            access = file_service.Access(report, file_service.OWNER)
            signature_service.sign_file(access, alice, alice_keys)
            share_service.share_file(access, alice, alice_keys, "bob", "download")
            grades = file_service.upload_file(
                alice, FileStorage(io.BytesIO(SAMPLE_CSV), filename="grades.csv"),
                "Sample spreadsheet shared with bob as view-only")
            share_service.share_file(file_service.Access(grades, file_service.OWNER), alice, alice_keys, "bob", "view")
            click.echo("+ alice uploaded confidential-report.txt (signed, shared with bob: download)")
            click.echo("+ alice uploaded grades.csv (shared with bob: view)")
        if created:
            click.echo("Note these passwords now: they are shown only once and are not stored anywhere.")
        click.echo("Demo data ready. Run: python run.py")
