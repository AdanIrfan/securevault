"""Admin area. Every route is protected by @admin_required (server-side)."""
from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from ..models.user import ROLES
from ..security.decorators import admin_required
from ..services import admin_service, audit_service, stats_service

bp = Blueprint("admin", __name__, url_prefix="/admin")


def _me():
    return current_user._get_current_object()


@bp.route("/")
@login_required
@admin_required
def dashboard():
    return render_template("admin/dashboard.html", s=stats_service.admin_dashboard(), meta=audit_service.event_meta)


@bp.route("/users")
@login_required
@admin_required
def users():
    q = (request.args.get("q") or "").strip()[:64]
    role = request.args.get("role", "")
    status = request.args.get("status", "")
    users_list, file_counts = admin_service.list_users(q, role, status)
    return render_template("admin/users.html", users=users_list, file_counts=file_counts,
                           q=q, role=role, status=status, roles=ROLES)


def _do(action):
    try:
        user = action()
    except admin_service.AdminError as exc:
        flash(str(exc), "warning")
    else:
        return user
    return None


@bp.route("/users/<public_id>/active", methods=["POST"])
@login_required
@admin_required
def toggle_active(public_id):
    activate = request.form.get("active") == "1"
    user = _do(lambda: admin_service.set_active(public_id, _me(), activate))
    if user:
        flash(f"{user.username} has been {'activated' if activate else 'deactivated and signed out'}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<public_id>/unlock", methods=["POST"])
@login_required
@admin_required
def unlock(public_id):
    user = _do(lambda: admin_service.unlock(public_id, _me()))
    if user:
        flash(f"Login lockout cleared for {user.username}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<public_id>/role", methods=["POST"])
@login_required
@admin_required
def change_role(public_id):
    role = request.form.get("role", "")
    user = _do(lambda: admin_service.set_role(public_id, _me(), role))
    if user:
        flash(f"{user.username} is now {user.role}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/files")
@login_required
@admin_required
def files():
    q = (request.args.get("q") or "").strip()[:64]
    files_list, share_counts = admin_service.all_files(q)
    return render_template("admin/files.html", files=files_list, share_counts=share_counts, q=q)
