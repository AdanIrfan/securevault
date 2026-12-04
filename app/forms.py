"""WTForms definitions. Every form carries a CSRF token via Flask-WTF."""
from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileRequired
from wtforms import BooleanField, PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, EqualTo, Length, Optional, Regexp, ValidationError

from .security.passwords import MAX_LENGTH, password_problems

USERNAME_RE = r"^[A-Za-z0-9_.-]{3,32}$"
# Deliberately simple syntactic check (no external dependency); uniqueness is checked in the service.
EMAIL_RE = r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,180}\.[A-Za-z]{2,24}$"


class StrongPassword:
    """WTForms validator applying the shared password policy."""

    def __init__(self, username_field: str | None = "username"):
        self.username_field = username_field

    def __call__(self, form, field):
        username = ""
        if self.username_field and self.username_field in form:
            username = form[self.username_field].data or ""
        elif getattr(form, "_username", None):
            username = form._username
        problems = password_problems(field.data or "", username)
        if problems:
            raise ValidationError(" ".join(problems))


class RegisterForm(FlaskForm):
    username = StringField("Username", validators=[
        DataRequired(), Regexp(USERNAME_RE, message="3–32 characters: letters, digits, _ . -")])
    email = StringField("Email", validators=[
        DataRequired(), Length(max=254), Regexp(EMAIL_RE, message="Enter a valid email address.")])
    full_name = StringField("Full name", validators=[Optional(), Length(max=80)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=MAX_LENGTH), StrongPassword()])
    confirm = PasswordField("Confirm password", validators=[
        DataRequired(), EqualTo("password", message="Passwords do not match.")])
    agree = BooleanField("I understand my private keys are protected by this password and cannot be recovered by an admin.",
                         validators=[DataRequired(message="Please acknowledge to continue.")])
    submit = SubmitField("Create account")


class LoginForm(FlaskForm):
    username = StringField("Username or email", validators=[DataRequired(), Length(max=254)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=MAX_LENGTH)])
    submit = SubmitField("Sign in")


class UnlockForm(FlaskForm):
    password = PasswordField("Password", validators=[DataRequired(), Length(max=MAX_LENGTH)])
    submit = SubmitField("Unlock vault")


class ProfileForm(FlaskForm):
    full_name = StringField("Full name", validators=[Optional(), Length(max=80)])
    email = StringField("Email", validators=[
        DataRequired(), Length(max=254), Regexp(EMAIL_RE, message="Enter a valid email address.")])
    submit = SubmitField("Save changes")


class ChangePasswordForm(FlaskForm):
    current_password = PasswordField("Current password", validators=[DataRequired(), Length(max=MAX_LENGTH)])
    new_password = PasswordField("New password", validators=[
        DataRequired(), Length(max=MAX_LENGTH), StrongPassword(username_field=None)])
    confirm = PasswordField("Confirm new password", validators=[
        DataRequired(), EqualTo("new_password", message="Passwords do not match.")])
    submit = SubmitField("Change password")

    def __init__(self, username: str = "", *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._username = username


class UploadForm(FlaskForm):
    file = FileField("File", validators=[FileRequired(message="Choose a file to encrypt and upload.")])
    description = StringField("Description (optional)", validators=[Optional(), Length(max=300)])
    submit = SubmitField("Encrypt & upload")
