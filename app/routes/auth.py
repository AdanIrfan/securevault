"""Registration, login and logout."""
from urllib.parse import urlsplit

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

from ..forms import LoginForm, RegisterForm
from ..security.rate_limit import login_limiter
from ..services import audit_service as audit
from ..services import auth_service

bp = Blueprint("auth", __name__, url_prefix="/auth")


def safe_next(target: str | None, fallback: str) -> str:
    """Only allow same-site relative redirects (prevents open redirects)."""
    if target:
        parts = urlsplit(target)
        if not parts.scheme and not parts.netloc and target.startswith("/") and not target.startswith("//"):
            return target
    return fallback


def start_session(user, password: str) -> None:
    """Begin a fresh authenticated session (old session data discarded: anti-fixation)."""
    session.clear()
    login_user(user, remember=False)
    session.permanent = True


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
            start_session(user, form.password.data)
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
                start_session(result.user, form.password.data)
                audit.log_event(audit.LOGIN_SUCCESS, user=result.user, details="Password verified (Argon2id)")
                flash(f"Signed in as {result.user.username}.", "success")
                return redirect(safe_next(request.args.get("next"), url_for("dashboard.home")))
            flash(result.message, "danger")
    return render_template("auth/login.html", form=form)


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    user = current_user._get_current_object()
    audit.log_event(audit.LOGOUT, user=user)
    logout_user()
    session.clear()
    flash("You have been signed out and your vault is locked.", "info")
    return redirect(url_for("auth.login"))
