"""File upload, listing, details, download, preview and deletion."""
import io

from flask import Blueprint, Response, abort, current_app, flash, redirect, render_template, request, send_file, url_for
from flask_login import current_user, login_required

from ..extensions import db
from ..forms import UploadForm
from ..models.file import File
from ..models.share import FileShare
from ..security.decorators import vault_required
from ..security.validators import PREVIEWABLE, UploadRejected, escape_like
from ..services import audit_service as audit
from ..services import file_service, key_service, storage
from ..services.errors import IntegrityFailure
from .helpers import flash_integrity_failure, get_access_or_abort

bp = Blueprint("files", __name__, url_prefix="/files")

SORTS = {
    "newest": File.created_at.desc(), "oldest": File.created_at.asc(),
    "name": File.original_filename.asc(), "size": File.size_bytes.desc(),
}


def _me():
    return current_user._get_current_object()


@bp.route("/")
@login_required
def my_files():
    q = (request.args.get("q") or "").strip()[:100]
    sort = request.args.get("sort", "newest")
    stmt = db.select(File).where(File.owner_id == current_user.id)
    if q:
        # bound parameter (never string-built SQL) with LIKE wildcards escaped
        stmt = stmt.where(File.original_filename.ilike(f"%{escape_like(q)}%", escape="\\"))
    stmt = stmt.order_by(SORTS.get(sort, SORTS["newest"]))
    files = db.session.execute(stmt).scalars().all()
    return render_template("files/my_files.html", files=files, q=q, sort=sort)


@bp.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    form = UploadForm()
    if form.validate_on_submit():
        try:
            record = file_service.upload_file(_me(), form.file.data, form.description.data)
        except UploadRejected as exc:
            audit.log_event(audit.UPLOAD_REJECTED, status="failure", severity="warning",
                            details=f"{(form.file.data.filename or '')[:80]}: {exc}")
            flash(str(exc), "danger")
        else:
            flash(f"“{record.original_filename}” was encrypted with AES-256-GCM and stored securely.", "success")
            return redirect(url_for("files.detail", public_id=record.public_id))
    elif request.method == "POST":
        for errors in form.errors.values():
            flash(" ".join(errors), "danger")
    cfg = current_app.config
    return render_template("files/upload.html", form=form,
                           allowed=sorted(cfg["ALLOWED_EXTENSIONS"]),
                           max_bytes=cfg["MAX_UPLOAD_MB"] * 1024 * 1024)


def _detail_context(access, inspector=None):
    file = access.file
    ctx = {"access": access, "file": file, "inspector": inspector,
           "previewable": file.extension in PREVIEWABLE,
           "blob_present": storage.exists(file.storage_name),
           "my_key": file.keys.filter_by(user_id=current_user.id).first(),
           "active_shares": [], "share_history": []}
    if access.is_owner:
        shares = file.shares.order_by(FileShare.created_at.desc()).all()
        ctx["active_shares"] = [s for s in shares if s.is_active]
        ctx["share_history"] = [s for s in shares if not s.is_active]
    return ctx


@bp.route("/<public_id>")
@login_required
def detail(public_id):
    access = get_access_or_abort(public_id)
    return render_template("files/detail.html", **_detail_context(access))


@bp.route("/<public_id>/inspect", methods=["POST"])
@login_required
@vault_required
def inspect(public_id):
    """Encryption demonstration: show stored ciphertext next to decrypted plaintext."""
    access = get_access_or_abort(public_id)
    try:
        data = file_service.inspect_encryption(access, _me(), key_service.session_keys(_me()))
    except IntegrityFailure as exc:
        audit.log_event(audit.INTEGRITY_FAIL, status="failure", severity="critical", target_type="file",
                        target_id=public_id, details=f"Inspector: {exc}")
        flash_integrity_failure(exc)
        return redirect(url_for("files.detail", public_id=public_id))
    return render_template("files/detail.html", **_detail_context(access, inspector=data))


@bp.route("/<public_id>/download", methods=["POST"])
@login_required
@vault_required
def download(public_id):
    access = get_access_or_abort(public_id, file_service.DOWNLOAD)
    me = _me()
    try:
        data = file_service.decrypt_file(access, me, key_service.session_keys(me))
    except IntegrityFailure as exc:
        file_service.mark_verified(access.file, False)
        audit.log_event(audit.INTEGRITY_FAIL, status="failure", severity="critical", target_type="file",
                        target_id=public_id, details=f"Download blocked: {exc}")
        flash_integrity_failure(exc)
        return redirect(url_for("files.detail", public_id=public_id))
    file_service.mark_verified(access.file, True)
    file_service.record_download(access, me)
    return send_file(io.BytesIO(data), mimetype=access.file.mime_type, as_attachment=True,
                     download_name=access.file.original_filename, max_age=0)


@bp.route("/<public_id>/preview")
@login_required
@vault_required
def preview(public_id):
    """Inline preview for safe types; view permission is enough."""
    access = get_access_or_abort(public_id)
    file = access.file
    if file.extension not in PREVIEWABLE:
        abort(404)
    me = _me()
    try:
        data = file_service.decrypt_file(access, me, key_service.session_keys(me), purpose="preview")
    except IntegrityFailure as exc:
        audit.log_event(audit.INTEGRITY_FAIL, status="failure", severity="critical", target_type="file",
                        target_id=public_id, details=f"Preview blocked: {exc}")
        flash_integrity_failure(exc)
        return redirect(url_for("files.detail", public_id=public_id))
    audit.log_event(audit.FILE_PREVIEW, user=me, target_type="file", target_id=public_id)
    # Text types are always served as text/plain so browsers never interpret markup.
    if file.mime_type.startswith("text/") or file.extension == "json":
        try:
            data.decode("utf-8")
            mimetype = "text/plain; charset=utf-8"
        except UnicodeDecodeError:
            mimetype = "text/plain; charset=windows-1252"  # legacy (e.g. Excel) text files
    else:
        mimetype = file.mime_type
    resp = Response(data, mimetype=mimetype)
    resp.headers["Content-Disposition"] = "inline"
    if file.extension == "pdf":
        # Browsers' built-in PDF viewers refuse to run inside a CSP sandbox, so PDFs get
        # a lock-down policy instead: no network access, no framing by other sites.
        resp.headers["Content-Security-Policy"] = "default-src 'none'; object-src 'self'; frame-ancestors 'none'"
    else:
        # Sandbox: even if content were malicious it cannot run scripts or reach the app origin.
        resp.headers["Content-Security-Policy"] = "sandbox; default-src 'none'; img-src 'self'; style-src 'unsafe-inline'"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@bp.route("/<public_id>/encrypted")
@login_required
def download_encrypted(public_id):
    """Owner-only: download the raw ciphertext blob to show what is stored on disk."""
    access = get_access_or_abort(public_id, file_service.OWNER)
    try:
        blob = storage.read_blob(access.file.storage_name)
    except FileNotFoundError:
        audit.log_event(audit.INTEGRITY_FAIL, status="failure", severity="critical", target_type="file",
                        target_id=public_id, details="Encrypted blob missing from storage")
        flash("The encrypted blob for this file is missing from storage.", "danger")
        return redirect(url_for("files.detail", public_id=public_id))
    audit.log_event(audit.FILE_DOWNLOAD, target_type="file", target_id=public_id,
                    details="Raw encrypted blob downloaded (ciphertext only, no key)")
    return send_file(io.BytesIO(blob), mimetype="application/octet-stream", as_attachment=True,
                     download_name=f"{access.file.original_filename}.enc", max_age=0)


@bp.route("/<public_id>/delete", methods=["POST"])
@login_required
def delete(public_id):
    access = get_access_or_abort(public_id, file_service.OWNER)
    name = access.file.original_filename
    file_service.delete_file(access, _me())
    flash(f"“{name}” and all of its keys were permanently deleted.", "success")
    return redirect(url_for("files.my_files"))
