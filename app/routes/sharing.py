"""Sharing: grant, change and revoke access; shared-with-me listing; user search API."""
from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from ..models.share import PERMISSIONS
from ..security.decorators import vault_required
from ..services import file_service, key_service, share_service
from ..services.errors import AccessDenied, ShareError
from .helpers import get_access_or_abort

bp = Blueprint("sharing", __name__)


def _me():
    return current_user._get_current_object()


@bp.route("/shared")
@login_required
def shared_with_me():
    tab = request.args.get("tab", "with-me")
    return render_template("files/shared.html", tab=tab,
                           incoming=share_service.shared_with(_me()),
                           outgoing=share_service.shared_by(_me()))


@bp.route("/files/<public_id>/share", methods=["POST"])
@login_required
@vault_required
def share(public_id):
    access = get_access_or_abort(public_id, file_service.OWNER)
    username = (request.form.get("username") or "")[:32]
    permission = request.form.get("permission", "view")
    try:
        share_obj = share_service.share_file(access, _me(), key_service.session_keys(_me()), username, permission)
    except ShareError as exc:
        flash(str(exc), "warning")
    else:
        flash(f"Shared with {share_obj.recipient.username} ({share_obj.permission}). "
              f"The file key was wrapped with their RSA public key.", "success")
    return redirect(url_for("files.detail", public_id=public_id) + "#sharing")


def _share_or_abort(share_id: int):
    try:
        return share_service.get_owned_share(share_id, _me())
    except AccessDenied:
        abort(403)
    except ShareError as exc:
        flash(str(exc), "warning")
        return None


def _back(share_obj):
    if request.form.get("back") == "shared":
        return redirect(url_for("sharing.shared_with_me", tab="by-me"))
    return redirect(url_for("files.detail", public_id=share_obj.file.public_id) + "#sharing")


@bp.route("/shares/<int:share_id>/permission", methods=["POST"])
@login_required
def change_permission(share_id):
    share_obj = _share_or_abort(share_id)
    if share_obj is None:
        return redirect(url_for("sharing.shared_with_me", tab="by-me"))
    permission = request.form.get("permission")
    if permission not in PERMISSIONS:
        abort(400)
    share_service.update_permission(share_obj, _me(), permission)
    flash(f"{share_obj.recipient.username} now has {permission} access.", "success")
    return _back(share_obj)


@bp.route("/shares/<int:share_id>/revoke", methods=["POST"])
@login_required
def revoke(share_id):
    share_obj = _share_or_abort(share_id)
    if share_obj is None:
        return redirect(url_for("sharing.shared_with_me", tab="by-me"))
    share_service.revoke(share_obj, _me())
    flash(f"Access revoked. {share_obj.recipient.username}'s wrapped key was destroyed.", "success")
    return _back(share_obj)


@bp.route("/api/users/search")
@login_required
def search_users():
    users = share_service.search_users(request.args.get("q", "")[:32], _me())
    return jsonify(users=[{"username": u.username, "fingerprint": (u.enc_key_fingerprint or "")[:14]} for u in users])
