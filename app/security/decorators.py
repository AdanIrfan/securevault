"""Authorization decorators. Enforcement is server-side, independent of the UI."""
from functools import wraps

from flask import abort, flash, redirect, request, url_for
from flask_login import current_user


def admin_required(view):
    """Allow only authenticated admins; others get 403 and an audit entry."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated:
            return redirect(url_for("auth.login", next=request.path))
        if not current_user.is_admin:
            from ..services import audit_service as audit
            audit.log_event(audit.UNAUTHORIZED, status="failure", severity="critical",
                            details=f"Non-admin requested {request.method} {request.path}")
            abort(403)
        return view(*args, **kwargs)
    return wrapper


def vault_required(view):
    """Require that this session's private keys are unlocked (needed for crypto)."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        from ..services import key_service
        if current_user.is_authenticated and not key_service.is_unlocked(current_user):
            if request.path.startswith("/api/"):
                return {"error": "Vault locked", "message": "Re-enter your password to unlock your keys."}, 423
            flash("Your vault is locked. Enter your password to unlock your private keys.", "warning")
            return redirect(url_for("auth.unlock", next=request.full_path if request.method == "GET" else None))
        return view(*args, **kwargs)
    return wrapper
