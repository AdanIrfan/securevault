"""Digital signature pages: sign, verify, verify a local copy, export."""
import io
import json
import shlex
import zipfile

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, send_file, url_for
from flask_login import current_user, login_required

from ..extensions import db
from ..models.file import File
from ..security.decorators import vault_required
from ..security.validators import safe_display_name
from ..services import audit_service as audit
from ..services import file_service, key_service, signature_service
from ..services.errors import IntegrityFailure
from .helpers import flash_integrity_failure, get_access_or_abort

bp = Blueprint("signatures", __name__, url_prefix="/signatures")


def _me():
    return current_user._get_current_object()


def _context(results=None, focus=None):
    files = db.session.execute(
        file_service.accessible_files_query(_me()).order_by(File.created_at.desc())).scalars().all()
    signed = [(f, signature_service.signature_for(f)) for f in files]
    return {"rows": signed, "results": results, "focus": focus,
            "signed_rows": [(f, s) for f, s in signed if s]}


@bp.route("/")
@login_required
def index():
    return render_template("signatures/index.html", **_context())


@bp.route("/<public_id>/sign", methods=["POST"])
@login_required
@vault_required
def sign(public_id):
    access = get_access_or_abort(public_id, file_service.OWNER)
    try:
        signature_service.sign_file(access, _me(), key_service.session_keys(_me()))
    except IntegrityFailure as exc:
        audit.log_event(audit.INTEGRITY_FAIL, status="failure", severity="critical", target_type="file",
                        target_id=public_id, details=f"Signing refused: {exc}")
        flash_integrity_failure(exc)
    else:
        flash(f"“{access.file.original_filename}” signed with RSA-PSS (SHA-256) using your signing key.", "success")
    return redirect(request.form.get("back") == "detail" and url_for("files.detail", public_id=public_id)
                    or url_for("signatures.index"))


def _signature_or_404(file):
    sig = signature_service.signature_for(file)
    if sig is None:
        flash("This file has not been signed yet.", "warning")
        return None
    return sig


@bp.route("/<public_id>/verify", methods=["POST"])
@login_required
@vault_required
def verify(public_id):
    access = get_access_or_abort(public_id)
    sig = _signature_or_404(access.file)
    if sig is None:
        return redirect(url_for("signatures.index"))
    result = signature_service.verify_stored(access, _me(), key_service.session_keys(_me()), sig)
    return render_template("signatures/index.html", **_context([result], access.file))


@bp.route("/compare", methods=["POST"])
@login_required
def compare():
    access = get_access_or_abort((request.form.get("file_id") or "")[:32])
    sig = _signature_or_404(access.file)
    if sig is None:
        return redirect(url_for("signatures.index"))
    upload = request.files.get("local_file")
    if not upload or not upload.filename:
        flash("Choose the local copy to verify.", "warning")
        return redirect(url_for("signatures.index"))
    limit = current_app.config["MAX_UPLOAD_MB"] * 1024 * 1024
    data = upload.read(limit + 1)
    if len(data) > limit:
        flash("That file is larger than the upload limit.", "danger")
        return redirect(url_for("signatures.index"))
    result = signature_service.verify_local_copy(access, _me(), sig, data, safe_display_name(upload.filename) or "file")
    return render_template("signatures/index.html", **_context([result], access.file))


@bp.route("/<public_id>/export")
@login_required
def export(public_id):
    """Download signature + signer public key so it can be verified outside SecureVault (e.g. OpenSSL)."""
    access = get_access_or_abort(public_id)
    sig = signature_service.signature_for(access.file)
    if sig is None:
        abort(404)
    name = access.file.original_filename
    meta = {
        "file": name, "algorithm": sig.algorithm, "hash": "SHA-256", "mgf": "MGF1-SHA256",
        "salt_length": "max", "signed_sha256": sig.signed_sha256, "signer": sig.signer.username,
        "public_key_fingerprint": sig.public_key_fingerprint, "signed_at": sig.created_at.isoformat() + "Z",
        "openssl_verify": (f"openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:-2 "
                           f"-verify signer_public.pem -signature {shlex.quote(name + '.sig')} {shlex.quote(name)}"),
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{name}.sig", sig.signature)
        zf.writestr("signer_public.pem", sig.public_key_pem)
        zf.writestr("signature.json", json.dumps(meta, indent=2))
    buf.seek(0)
    return send_file(buf, mimetype="application/zip", as_attachment=True,
                     download_name=f"{name}.signature.zip", max_age=0)
