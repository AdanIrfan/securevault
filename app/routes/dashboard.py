"""User dashboard."""
from flask import Blueprint, render_template
from flask_login import current_user, login_required

from ..services import audit_service, stats_service

bp = Blueprint("dashboard", __name__, url_prefix="/dashboard")


@bp.route("/")
@login_required
def home():
    stats = stats_service.user_dashboard(current_user._get_current_object())
    return render_template("dashboard.html", s=stats, meta=audit_service.event_meta)
