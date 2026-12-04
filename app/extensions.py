"""Flask extension singletons, initialised in the application factory."""
from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import CSRFProtect

db = SQLAlchemy()
csrf = CSRFProtect()
login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.login_message = "Please sign in to access that page."
login_manager.login_message_category = "warning"
# "strong" invalidates the session if the client's IP/user-agent fingerprint changes.
login_manager.session_protection = "strong"
