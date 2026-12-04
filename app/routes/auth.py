"""Registration, login and logout."""
from urllib.parse import urlsplit

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

from ..extensions import db
from ..forms import LoginForm, RegisterForm, UnlockForm
from ..security.rate_limit import login_limiter
from ..services import audit_service as audit
from ..services import auth_service, key_service

bp = Blueprint("auth", __name__, url_prefix="/auth")


def safe_next(target: str | None, fallback: str) -> str:
    """Only allow same-site relative redirects (prevents open redirects)."""
    if target:
        parts = urlsplit(target)
        if not parts.scheme and not parts.netloc and target.startswith("/") and not target.startswith("//"):
            return target
    return fallback


def start_session(user, keys) -> None:
    """Begin a fresh authenticated session (old session data discarded: anti-fixation)
    and place the user's unlocked private keys in the session vault."""
    key_service.lock_session()
    session.clear()
    login_user(user, remember=False)
    session.permanent = True
    key_service.store_in_session(user, keys)


@bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))
    form = RegisterForm()
    if form.validate_on_submit():
        try:
            user = auth_service.register_user(form.username.data, form.email.data,
                                              form.password.data, form.full_name.data)
        except auth_service.RegistrationError as exc:
            flash(str(exc), "danger")
        else:
            keys = key_service.generate_user_keys(user, form.password.data)
            start_session(user, keys)
            audit.log_event(audit.LOGIN_SUCCESS, user=user, details="First login after registration")
            flash("Welcome to SecureVault! Your account and cryptographic keys are ready.", "success")
            return redirect(url_for("dashboard.home"))
    return render_template("auth/register.html", form=form)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))
    form = LoginForm()
    if request.method == "POST":
        ip = request.remote_addr or "unknown"
        cfg = current_app.config
        key = f"login:{ip}"
        if login_limiter.is_limited(key, cfg["LOGIN_RATE_LIMIT"], cfg["LOGIN_RATE_WINDOW_SECONDS"]):
            audit.log_event(audit.LOGIN_BLOCKED, status="failure", severity="warning",
                            username=(form.username.data or "")[:64], details=f"IP rate limit exceeded ({ip})")
            abort(429)
        if form.validate_on_submit():
            login_limiter.hit(key, cfg["LOGIN_RATE_WINDOW_SECONDS"])
            result = auth_service.authenticate(form.username.data, form.password.data, ip=ip)
            if result.ok:
                user = result.user
                if user.has_keys:
                    keys = key_service.decrypt_user_keys(user, form.password.data)
                else:  # accounts created without keys (e.g. via CLI) get them on first login
                    keys = key_service.generate_user_keys(user, form.password.data)
                start_session(user, keys)
                audit.log_event(audit.LOGIN_SUCCESS, user=user,
                                details="Password verified (Argon2id); private keys unlocked")
                flash(f"Signed in as {result.user.username}.", "success")
                return redirect(safe_next(request.args.get("next"), url_for("dashboard.home")))
            flash(result.message, "danger")
    return render_template("auth/login.html", form=form)


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    user = current_user._get_current_object()
    key_service.lock_session()  # erase this session's keys from server memory
    audit.log_event(audit.LOGOUT, user=user)
    logout_user()
    session.clear()
    flash("You have been signed out and your vault is locked.", "info")
    return redirect(url_for("auth.login"))


def _force_logout(message: str):
    key_service.lock_session()
    logout_user()
    session.clear()
    flash(message, "danger")
    return redirect(url_for("auth.login"))


@bp.route("/unlock", methods=["GET", "POST"])
@login_required
def unlock():
    """Re-derive the KEK and unlock private keys when the session vault is empty."""
    form = UnlockForm()
    target = safe_next(request.args.get("next"), url_for("dashboard.home"))
    if key_service.is_unlocked(current_user):
        return redirect(target)
    if form.validate_on_submit():
        user = current_user._get_current_object()
        ip = request.remote_addr or "unknown"
        cfg = current_app.config
        key = f"unlock:{ip}"
        if login_limiter.is_limited(key, cfg["LOGIN_RATE_LIMIT"], cfg["LOGIN_RATE_WINDOW_SECONDS"]):
            abort(429)
        login_limiter.hit(key, cfg["LOGIN_RATE_WINDOW_SECONDS"])
        from ..security.passwords import verify_password
        if user.is_locked():
            return _force_logout("Too many failed attempts. The account is temporarily locked; sign in again later.")
        if verify_password(user.password_hash, form.password.data):
            user.failed_login_count = 0
            db.session.commit()
            key_service.unlock_session(user, form.password.data)
            audit.log_event(audit.VAULT_UNLOCK, user=user, details="Private keys unlocked for session")
            flash("Vault unlocked.", "success")
            return redirect(target)
        # Wrong unlock passwords count toward the same lockout as failed logins, so a
        # stolen session cookie cannot be used to guess the password indefinitely.
        if auth_service.record_failed_password(user, "Wrong password on vault unlock"):
            return _force_logout("Too many failed attempts. The account is temporarily locked.")
        flash("Incorrect password.", "danger")
    return render_template("auth/unlock.html", form=form)
