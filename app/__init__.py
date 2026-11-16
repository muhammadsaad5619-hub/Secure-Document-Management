"""
app/__init__.py  --  [Member C: Audit, UI, Integration]

Application factory: builds the Flask app and wires the three security
layers together (Member A crypto/storage, Member B auth/access control,
Member C audit/UI).
"""
from __future__ import annotations

from pathlib import Path

from flask import Flask, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, logout_user
from flask_wtf.csrf import CSRFError

from . import keystore
from .config import Config
from .extensions import csrf, db, limiter, login_manager


def create_app(config_object: type = Config, **overrides) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_object)
    app.config.update(overrides)

    # Fail closed: refuse to start with missing or placeholder secrets.
    for name in ("SECRET_KEY", "AUDIT_KEY"):
        value = app.config.get(name) or ""
        if len(value) < 32 or value.startswith("replace-"):
            raise RuntimeError(
                f"{name} is missing. Copy .env.example to .env and set a random value "
                f'(python -c "import secrets; print(secrets.token_hex(32))").')

    Path(app.config["STORAGE_DIR"]).mkdir(parents=True, exist_ok=True)

    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message_category = "warning"
    # "strong": the session is dropped if the client's IP/browser changes,
    # which makes a stolen session cookie harder to reuse.
    login_manager.session_protection = "strong"

    from .models import User

    @login_manager.user_loader
    def load_user(user_id: str):
        return db.session.get(User, int(user_id))

    from .routes import admin, auth, documents, sharing
    for blueprint in (auth.bp, documents.bp, sharing.bp, admin.bp):
        app.register_blueprint(blueprint)

    with app.app_context():
        from .audit import install_append_only_triggers
        db.create_all()
        install_append_only_triggers()

    _register_session_guard(app)
    _register_security_headers(app)
    _register_error_pages(app)
    _register_template_helpers(app)
    return app


def _register_session_guard(app: Flask) -> None:
    @app.before_request
    def enforce_live_session():
        """Runs before EVERY request of a logged-in user.

        The login is only valid while the server still holds that session's
        keys. It ends when: the session was idle for 15 minutes, the user
        logged out elsewhere, an admin locked the account, or the server
        restarted (the keys only ever existed in memory).
        """
        if not current_user.is_authenticated:
            return None
        sid = session.get("sid")
        entry = keystore.get(sid, app.config["IDLE_TIMEOUT_SECONDS"])
        if (entry is not None and not entry.pending_2fa
                and entry.user_id == current_user.id and not current_user.is_locked()):
            return None

        from .audit import log_event
        user_id = current_user.id
        keystore.destroy(sid)
        logout_user()
        session.clear()
        log_event(user_id, "LOGOUT", details="session ended by server (idle timeout or lock)")
        if request.endpoint == "static":
            return None
        flash("Your session has ended. Please sign in again.", "warning")
        return redirect(url_for("auth.login"))


def _register_security_headers(app: Flask) -> None:
    @app.after_request
    def set_headers(response):
        # Only our own scripts/styles may run: limits the damage of any XSS bug.
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; object-src 'none'; "
            "frame-ancestors 'none'; form-action 'self'; base-uri 'self'")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")   # no MIME sniffing
        response.headers.setdefault("X-Frame-Options", "DENY")             # no clickjacking
        response.headers.setdefault("Referrer-Policy", "no-referrer")      # URLs hold doc ids
        if request.endpoint != "static":
            # Pages may show filenames and document previews: never cache them.
            response.headers.setdefault("Cache-Control", "no-store")
        return response


def _register_error_pages(app: Flask) -> None:
    messages = {
        400: ("Bad request", "The request was not valid."),
        401: ("Sign in required", "Your session is not active. Sign in again."),
        403: ("Forbidden", "You do not have permission to do that. The attempt was logged."),
        404: ("Not found", "That page or document does not exist, or you have no access to it."),
        409: ("Conflict", "The document is in a state that does not allow this action."),
        413: ("File too large", "The upload limit is 10 MB."),
        429: ("Too many requests", "Slow down and try again in a minute."),
    }

    def make_handler(code: int):
        def handler(error):
            title, text = messages[code]
            return render_template("error.html", code=code, title=title, text=text), code
        return handler

    for code in messages:
        app.register_error_handler(code, make_handler(code))

    @app.errorhandler(CSRFError)
    def csrf_error(error):
        return render_template(
            "error.html", code=400, title="Request blocked",
            text="The security token of this form was missing or expired (CSRF protection). "
                 "Go back, reload the page and try again."), 400


def _register_template_helpers(app: Flask) -> None:
    @app.template_filter("datetime")
    def format_datetime(value) -> str:
        if value is None:
            return "-"
        if isinstance(value, str):                 # audit timestamps are ISO text
            return value.replace("T", " ")[:19] + " UTC"
        return value.strftime("%Y-%m-%d %H:%M") + " UTC"

    @app.template_filter("filesize")
    def format_filesize(size: int) -> str:
        for unit in ("bytes", "KB", "MB"):
            if size < 1024 or unit == "MB":
                return f"{size} {unit}" if unit == "bytes" else f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} MB"
