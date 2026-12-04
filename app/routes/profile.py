"""User profile, password change and key information."""
from flask import Blueprint, Response, flash, redirect, render_template, url_for
from flask_login import current_user, login_required
from sqlalchemy import func

from ..extensions import db
from ..forms import ChangePasswordForm, ProfileForm
from ..models.user import User
from ..security.decorators import vault_required
from ..services import audit_service as audit
from ..services import key_service

bp = Blueprint("profile", __name__, url_prefix="/profile")


@bp.route("/", methods=["GET", "POST"])
@login_required
def index():
    user = current_user._get_current_object()
    form = ProfileForm(obj=user, prefix="profile")
    pw_form = ChangePasswordForm(username=user.username, prefix="pw")
    if form.submit.data and form.validate_on_submit():
        email = form.email.data.strip().lower()
        taken = db.session.execute(
            db.select(User).where(func.lower(User.email) == email, User.id != user.id)).scalar_one_or_none()
        if taken:
            flash("That email address is already in use.", "danger")
        else:
            changes = []
            if email != user.email:
                changes.append("email")
            if (form.full_name.data or None) != user.full_name:
                changes.append("full name")
            user.email = email
            user.full_name = (form.full_name.data or "").strip() or None
            db.session.commit()
            if changes:
                audit.log_event(audit.PROFILE_UPDATE, user=user, details="Changed " + ", ".join(changes))
            flash("Profile updated.", "success")
            return redirect(url_for("profile.index"))
    return render_template("profile.html", form=form, pw_form=pw_form,
                           unlocked=key_service.is_unlocked(user))


@bp.route("/password", methods=["POST"])
@login_required
@vault_required
def change_password():
    user = current_user._get_current_object()
    pw_form = ChangePasswordForm(username=user.username, prefix="pw")
    if pw_form.validate_on_submit():
        try:
            key_service.change_password(user, pw_form.current_password.data, pw_form.new_password.data)
        except key_service.WrongPassword:
            audit.log_event(audit.PASSWORD_CHANGE, status="failure", severity="warning", user=user,
                            details="Password change rejected: wrong current password")
            flash("Your current password is incorrect.", "danger")
        else:
            flash("Password changed. Your private keys were re-encrypted with the new password.", "success")
        return redirect(url_for("profile.index"))
    form = ProfileForm(obj=user, prefix="profile")
    return render_template("profile.html", form=form, pw_form=pw_form,
                           unlocked=key_service.is_unlocked(user)), 400


@bp.route("/public-key/<kind>.pem")
@login_required
def public_key(kind: str):
    """Download one of your own PUBLIC keys (private keys are never exported)."""
    user = current_user._get_current_object()
    pem = {"encryption": user.enc_public_key, "signing": user.sign_public_key}.get(kind)
    if not pem:
        return redirect(url_for("profile.index"))
    return Response(pem, mimetype="application/x-pem-file",
                    headers={"Content-Disposition": f'attachment; filename="{user.username}-{kind}-public.pem"'})
