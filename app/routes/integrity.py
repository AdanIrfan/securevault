"""Integrity verification pages."""
from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from ..extensions import db
from ..security.decorators import vault_required
from ..services import file_service, integrity_service, key_service
from .helpers import get_access_or_abort

bp = Blueprint("integrity", __name__, url_prefix="/integrity")


def _me():
    return current_user._get_current_object()


def _files():
    stmt = file_service.accessible_files_query(_me()).order_by(file_service.File.created_at.desc())
    return db.session.execute(stmt).scalars().all()


@bp.route("/")
@login_required
def index():
    return render_template("integrity/index.html", files=_files(), results=None)


@bp.route("/<public_id>/verify", methods=["POST"])
@login_required
@vault_required
def verify(public_id):
    access = get_access_or_abort(public_id)
    result = integrity_service.verify_stored(access, _me(), key_service.session_keys(_me()))
    return render_template("integrity/index.html", files=_files(), results=[result], focus=access.file)


@bp.route("/verify-all", methods=["POST"])
@login_required
@vault_required
def verify_all():
    me = _me()
    keys = key_service.session_keys(me)
    results = [integrity_service.verify_stored(file_service.get_access(me, f.public_id), me, keys) for f in _files()]
    if not results:
        flash("There are no files to verify yet.", "info")
        return redirect(url_for("integrity.index"))
    bad = sum(not r.ok for r in results)
    flash(f"Verified {len(results)} file(s): {len(results) - bad} intact, {bad} modified.",
          "danger" if bad else "success")
    return render_template("integrity/index.html", files=_files(), results=results)


@bp.route("/compare", methods=["POST"])
@login_required
def compare():
    """Hash a local copy the user uploads and compare it to the recorded SHA-256."""
    access = get_access_or_abort((request.form.get("file_id") or "")[:32])
    upload = request.files.get("local_file")
    if not upload or not upload.filename:
        flash("Choose the local copy you want to compare.", "warning")
        return redirect(request.referrer or url_for("integrity.index"))
    limit = current_app.config["MAX_UPLOAD_MB"] * 1024 * 1024
    data = upload.read(limit + 1)
    if len(data) > limit:
        flash("That file is larger than the upload limit.", "danger")
        return redirect(url_for("integrity.index"))
    from ..security.validators import safe_display_name
    result = integrity_service.verify_local_copy(access, _me(), data, safe_display_name(upload.filename) or "file")
    return render_template("integrity/index.html", files=_files(), results=[result], focus=access.file)
