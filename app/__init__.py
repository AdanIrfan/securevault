"""SecureVault application factory."""
import os
from datetime import datetime

from flask import Flask, render_template, request
from flask_wtf.csrf import CSRFError

from config import CONFIGS, resolve_secret_key

from .extensions import csrf, db, login_manager
from .security.headers import init_security_headers


def create_app(config_name: str | None = None, overrides: dict | None = None) -> Flask:
    config_name = config_name or os.environ.get("SECUREVAULT_ENV", "development")
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(CONFIGS.get(config_name, CONFIGS["development"]))
    app.config["ENV_NAME"] = config_name
    if overrides:
        app.config.update(overrides)
    app.config["SECRET_KEY"] = resolve_secret_key(app.config)

    os.makedirs(app.instance_path, exist_ok=True)
    os.makedirs(app.config["STORAGE_DIR"], exist_ok=True)

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    init_security_headers(app)

    _register_blueprints(app)
    _register_error_handlers(app)
    _register_template_helpers(app)

    from .cli import register_cli
    register_cli(app)

    with app.app_context():
        from . import models  # noqa: F401  (register models before create_all)
        db.create_all()

    return app


def _register_blueprints(app: Flask) -> None:
    from .routes import admin, auth, dashboard, files, integrity, logs, main, profile, sharing, signatures

    for module in (main, auth, dashboard, profile, files, sharing, integrity, signatures, logs, admin):
        app.register_blueprint(module.bp)


def _register_error_handlers(app: Flask) -> None:
    messages = {
        400: ("Bad request", "The request could not be processed."),
        403: ("Access denied", "You do not have permission to access this resource."),
        404: ("Not found", "The page or file you requested does not exist."),
        405: ("Method not allowed", "That action is not allowed here."),
        413: ("File too large", f"Uploads are limited to {app.config['MAX_UPLOAD_MB']} MB."),
        429: ("Too many requests", "Too many attempts. Please wait a few minutes and try again."),
        500: ("Server error", "Something went wrong. The incident has been noted."),
    }

    def render_error(code):
        title, message = messages.get(code, messages[500])
        if request.accept_mimetypes.best == "application/json" or request.path.startswith("/api/"):
            return {"error": title, "message": message}, code
        return render_template("errors/error.html", code=code, title=title, message=message), code

    for code in messages:
        app.register_error_handler(code, lambda e, c=code: render_error(c))

    @app.errorhandler(CSRFError)
    def handle_csrf(e):
        if request.path.startswith("/api/"):
            return {"error": "CSRF validation failed", "message": e.description}, 400
        return render_template(
            "errors/error.html", code=400, title="Security token expired",
            message="Your form's security token was missing or expired. Go back, refresh and try again.",
        ), 400


def _register_template_helpers(app: Flask) -> None:
    @app.template_filter("dt")
    def format_dt(value: datetime | None, fmt: str = "%d %b %Y, %H:%M") -> str:
        return value.strftime(fmt) + " UTC" if value else "—"

    @app.template_filter("filesize")
    def format_size(num: int | None) -> str:
        if num is None:
            return "—"
        size = float(num)
        for unit in ("B", "KB", "MB", "GB"):
            if size < 1024 or unit == "GB":
                return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
            size /= 1024
        return f"{num} B"

    @app.context_processor
    def inject_globals():
        return {
            "app_name": "SecureVault",
            "max_upload_mb": app.config["MAX_UPLOAD_MB"],
            # lets shared templates link only to blueprints that are registered
            "has_endpoint": lambda name: name in app.view_functions,
        }
