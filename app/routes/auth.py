"""
app/routes/auth.py  --  [Member B: Auth & Access Control]

Registration, login (+ optional TOTP), logout, password change and account
recovery.

Security properties implemented here:
  * Argon2id password hashes (never plaintext, never reversible encryption)
  * the same error message for "unknown user", "wrong password" and "locked",
    so the login form cannot be used to discover usernames
  * lockout for 15 minutes after 5 failures + per-IP rate limit
  * a brand-new session on every login (session fixation defence)
  * private keys unwrapped at login and kept only in server memory
"""
from __future__ import annotations

import base64
import io
import re
import time
from datetime import timedelta

import pyotp
import qrcode
from flask import (Blueprint, abort, current_app, flash, make_response, redirect,
                   render_template, request, session, url_for)
from flask_login import current_user, login_required, login_user, logout_user

from .. import crypto, keystore
from ..audit import log_event
from ..authz import current_keys
from ..extensions import db, limiter
from ..models import User, utcnow

bp = Blueprint("auth", __name__)

USERNAME_RE = re.compile(r"^[a-z0-9_]{3,32}$")
GENERIC_LOGIN_ERROR = ("Sign-in failed. Check the username and password. "
                       "After 5 failed attempts an account is locked for 15 minutes.")

# Verified when the username does not exist, so an unknown username takes as
# long to reject as a wrong password (no timing difference to measure).
_DUMMY_HASH = crypto.hash_password("dummy-password-for-timing-only")


def _login_limit() -> str:
    return current_app.config["LOGIN_RATE_LIMIT"]


# --------------------------------------------------------------------------
# Helpers (also used by seed.py and the tests)
# --------------------------------------------------------------------------
def password_problem(password: str) -> str | None:
    """Return why a password is not acceptable, or None if it is fine.
    Length is what matters most (NIST SP 800-63B), so the rule is simple."""
    minimum = current_app.config["PASSWORD_MIN_LENGTH"]
    if len(password) < minimum:
        return f"Password must be at least {minimum} characters long."
    if len(password) > 128:
        return "Password must be at most 128 characters long."
    return None


def create_user(username: str, password: str, role: str = "user") -> tuple[User, str]:
    """Create an account with its key pairs. Returns (user, recovery_key).

    The recovery key is returned so it can be shown ONCE; it is not stored.
    """
    keys = crypto.generate_user_keys()

    kek_salt = crypto.new_salt()
    kek = crypto.derive_kek(password, kek_salt)

    recovery_key = crypto.generate_recovery_key()
    recovery_salt = crypto.new_salt()
    recovery_kek = crypto.derive_kek(crypto.normalise_recovery_key(recovery_key), recovery_salt)

    user = User(
        username=username,
        password_hash=crypto.hash_password(password),
        role=role,
        x25519_public=keys.x25519_public,
        ed25519_public=keys.ed25519_public,
        wrapped_private_keys=crypto.wrap_private_keys(
            keys.x25519_private, keys.ed25519_private, kek),
        kek_salt=kek_salt,
        recovery_wrapped_keys=crypto.wrap_private_keys(
            keys.x25519_private, keys.ed25519_private, recovery_kek),
        recovery_salt=recovery_salt,
    )
    db.session.add(user)
    db.session.commit()
    return user, recovery_key


def _register_failure(user: User, reason: str) -> None:
    """Count a failed attempt and lock the account at the threshold."""
    user.failed_attempts += 1
    locked = user.failed_attempts >= current_app.config["LOCKOUT_THRESHOLD"]
    if locked:
        user.locked_until = utcnow() + timedelta(minutes=current_app.config["LOCKOUT_MINUTES"])
        user.failed_attempts = 0
    db.session.commit()
    log_event(user.id, "LOGIN_FAIL", result="FAIL", details=reason)
    if locked:
        log_event(user.id, "LOCKOUT", result="FAIL",
                  details=f"locked for {current_app.config['LOCKOUT_MINUTES']} minutes")


def _complete_login(user: User, sid: str):
    """Password (and TOTP, if enabled) are verified: open the real session."""
    user.failed_attempts = 0
    user.locked_until = None
    db.session.commit()

    next_url = session.get("next")
    session.clear()                 # drop everything from before the login
    session["sid"] = sid            # random id; the keys stay on the server
    login_user(user)
    log_event(user.id, "LOGIN_OK")
    return redirect(next_url if _is_safe_next(next_url) else url_for("documents.dashboard"))


def _is_safe_next(target: str | None) -> bool:
    """Only allow redirects to our own paths (prevents open redirects)."""
    return bool(target) and target.startswith("/") and not target.startswith("//") \
        and "\\" not in target


def _totp_step_if_valid(user: User, code: str) -> int | None:
    """Return the 30-second time step the code belongs to, or None.

    Accepts the previous/current/next step (clock drift) but never a step
    that was already used, so a code seen by an attacker cannot be replayed.
    """
    code = re.sub(r"\s", "", code)
    if not re.fullmatch(r"\d{6}", code) or not user.totp_secret:
        return None
    totp = pyotp.TOTP(user.totp_secret)
    now = time.time()
    for drift in (-1, 0, 1):
        moment = now + drift * 30
        if totp.verify(code, for_time=moment, valid_window=0):
            step = int(moment // 30)
            return step if step > user.totp_last_step else None
    return None


# --------------------------------------------------------------------------
# Register
# --------------------------------------------------------------------------
@bp.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])   # Argon2 is expensive: limit abuse
def register():
    if current_user.is_authenticated:
        return redirect(url_for("documents.dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        error = None
        if not USERNAME_RE.fullmatch(username):
            error = "Username must be 3-32 characters: lowercase letters, digits or underscore."
        elif password != confirm:
            error = "The two passwords do not match."
        elif password_problem(password):
            error = password_problem(password)
        elif db.session.query(User).filter_by(username=username).first():
            error = "That username is not available."

        if error:
            flash(error, "danger")
            return render_template("register.html", username=username), 400

        user, recovery_key = create_user(username, password)
        log_event(user.id, "REGISTER")
        # Rendered directly (no redirect) so the key is never stored anywhere.
        response = make_response(render_template(
            "recovery_key.html", recovery_key=recovery_key, username=username,
            heading="Account created"))
        response.headers["Cache-Control"] = "no-store"
        return response
    return render_template("register.html", username="")


# --------------------------------------------------------------------------
# Login / 2FA / logout
# --------------------------------------------------------------------------
@bp.route("/login", methods=["GET", "POST"])
@limiter.limit(_login_limit, methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("documents.dashboard"))
    if request.method == "GET":
        if _is_safe_next(request.args.get("next")):
            session["next"] = request.args["next"]
        return render_template("login.html")

    username = request.form.get("username", "").strip().lower()
    password = request.form.get("password", "")
    user = db.session.query(User).filter_by(username=username).first()

    if user is None:
        crypto.verify_password(_DUMMY_HASH, password)       # equalise timing
        log_event(None, "LOGIN_FAIL", result="FAIL", details="unknown username")
        flash(GENERIC_LOGIN_ERROR, "danger")
        return render_template("login.html"), 401

    if user.is_locked():
        # The password is NOT checked while locked, so guessing cannot continue.
        log_event(user.id, "LOGIN_FAIL", result="FAIL", details="account is locked")
        flash(GENERIC_LOGIN_ERROR, "danger")
        return render_template("login.html"), 401

    if not crypto.verify_password(user.password_hash, password):
        _register_failure(user, "wrong password")
        flash(GENERIC_LOGIN_ERROR, "danger")
        return render_template("login.html"), 401

    # Password correct: derive the KEK and unwrap the private keys into memory.
    try:
        kek = crypto.derive_kek(password, user.kek_salt)
        x_private, ed_private = crypto.unwrap_private_keys(user.wrapped_private_keys, kek)
    except crypto.CryptoError:
        log_event(user.id, "LOGIN_FAIL", result="FAIL", details="private keys failed to unwrap")
        flash("Your key material is damaged. Use account recovery.", "danger")
        return render_template("login.html"), 401

    if user.totp_enabled:
        # Keys wait in a PENDING entry; the user is not logged in yet.
        next_url = session.get("next")
        session.clear()
        session["pending_sid"] = keystore.create(user.id, x_private, ed_private, pending_2fa=True)
        if next_url:
            session["next"] = next_url
        return redirect(url_for("auth.two_factor"))

    return _complete_login(user, keystore.create(user.id, x_private, ed_private))


@bp.route("/login/2fa", methods=["GET", "POST"])
@limiter.limit(_login_limit, methods=["POST"])
def two_factor():
    sid = session.get("pending_sid")
    entry = keystore.get(sid, current_app.config["PENDING_2FA_SECONDS"], touch=False)
    if entry is None or not entry.pending_2fa:
        session.pop("pending_sid", None)
        flash("Please sign in again.", "warning")
        return redirect(url_for("auth.login"))

    user = db.session.get(User, entry.user_id)
    if request.method == "POST":
        step = None if user.is_locked() else _totp_step_if_valid(user, request.form.get("code", ""))
        if step is None:
            _register_failure(user, "wrong or reused TOTP code")
            if user.is_locked():
                keystore.destroy(sid)
                session.pop("pending_sid", None)
                flash(GENERIC_LOGIN_ERROR, "danger")
                return redirect(url_for("auth.login"))
            flash("That code is not valid. Enter the current 6-digit code.", "danger")
            return render_template("two_factor.html"), 401

        user.totp_last_step = step
        keystore.promote(sid)
        return _complete_login(user, sid)
    return render_template("two_factor.html")


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    user_id = current_user.id
    keystore.destroy(session.get("sid"))    # wipe the private keys from memory
    logout_user()
    session.clear()
    log_event(user_id, "LOGOUT")
    flash("You have been signed out.", "success")
    return redirect(url_for("auth.login"))


# --------------------------------------------------------------------------
# Account: password change and TOTP
# --------------------------------------------------------------------------
@bp.route("/account")
@login_required
def account():
    return render_template("account.html", qr_data_uri=None, totp_secret=None)


@bp.route("/account/password", methods=["POST"])
@login_required
@limiter.limit("5 per minute")
def change_password():
    current = request.form.get("current_password", "")
    new = request.form.get("new_password", "")
    confirm = request.form.get("confirm", "")

    if not crypto.verify_password(current_user.password_hash, current):
        log_event(current_user.id, "PASSWORD_CHANGE", result="FAIL",
                  details="current password was wrong")
        flash("Your current password was not correct.", "danger")
        return redirect(url_for("auth.account"))
    if new != confirm:
        flash("The two new passwords do not match.", "danger")
        return redirect(url_for("auth.account"))
    if password_problem(new):
        flash(password_problem(new), "danger")
        return redirect(url_for("auth.account"))

    # Re-wrap the SAME private keys under a KEK from the new password.
    # Documents and their wrapped DEKs do not change at all.
    keys = current_keys()
    user = current_user
    user.kek_salt = crypto.new_salt()
    user.wrapped_private_keys = crypto.wrap_private_keys(
        bytes(keys.x25519_private), bytes(keys.ed25519_private),
        crypto.derive_kek(new, user.kek_salt))
    user.password_hash = crypto.hash_password(new)
    db.session.commit()

    ended = keystore.destroy_user(user.id, keep_sid=session.get("sid"))
    log_event(user.id, "PASSWORD_CHANGE", details=f"other sessions ended: {ended}")
    flash("Password changed. Your other sessions were signed out.", "success")
    return redirect(url_for("auth.account"))


@bp.route("/account/2fa/setup", methods=["POST"])
@login_required
def totp_setup():
    """Create a new secret and show it as a QR code. 2FA is switched on only
    after the user proves the authenticator app works (totp_enable)."""
    if current_user.totp_enabled:
        flash("Two-factor authentication is already on.", "info")
        return redirect(url_for("auth.account"))
    current_user.totp_secret = pyotp.random_base32()
    db.session.commit()

    uri = pyotp.TOTP(current_user.totp_secret).provisioning_uri(
        name=current_user.username, issuer_name="Secure DMS")
    buffer = io.BytesIO()
    qrcode.make(uri).save(buffer, format="PNG")
    data_uri = "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode("ascii")

    response = make_response(render_template(
        "account.html", qr_data_uri=data_uri, totp_secret=current_user.totp_secret))
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.route("/account/2fa/enable", methods=["POST"])
@login_required
def totp_enable():
    step = _totp_step_if_valid(current_user, request.form.get("code", ""))
    if current_user.totp_enabled or step is None:
        flash("That code is not valid. Start the setup again and scan the new QR code.", "danger")
        return redirect(url_for("auth.account"))
    current_user.totp_enabled = True
    current_user.totp_last_step = step
    db.session.commit()
    log_event(current_user.id, "TOTP_CHANGE", details="two-factor enabled")
    flash("Two-factor authentication is now on.", "success")
    return redirect(url_for("auth.account"))


@bp.route("/account/2fa/disable", methods=["POST"])
@login_required
@limiter.limit("5 per minute")
def totp_disable():
    # Re-authenticate: a hijacked session alone must not be able to remove 2FA.
    if not crypto.verify_password(current_user.password_hash, request.form.get("password", "")):
        log_event(current_user.id, "TOTP_CHANGE", result="FAIL", details="wrong password")
        flash("Your password was not correct.", "danger")
        return redirect(url_for("auth.account"))
    current_user.totp_enabled = False
    current_user.totp_secret = None
    db.session.commit()
    log_event(current_user.id, "TOTP_CHANGE", details="two-factor disabled")
    flash("Two-factor authentication is now off.", "success")
    return redirect(url_for("auth.account"))


# --------------------------------------------------------------------------
# Recovery (forgotten password)
# --------------------------------------------------------------------------
@bp.route("/recover", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def recover():
    """Reset the password with the one-time recovery key.

    Without this, a forgotten password would make every document of the user
    permanently unreadable, because the KEK is derived from the password.
    A successful recovery issues a NEW recovery key (the old one stops working).
    """
    if current_user.is_authenticated:
        abort(403)
    if request.method == "GET":
        return render_template("recover.html")

    username = request.form.get("username", "").strip().lower()
    recovery_key = crypto.normalise_recovery_key(request.form.get("recovery_key", ""))
    new = request.form.get("new_password", "")
    confirm = request.form.get("confirm", "")
    generic = "Recovery failed. Check the username and the recovery key."

    if new != confirm or password_problem(new):
        flash(password_problem(new) or "The two new passwords do not match.", "danger")
        return render_template("recover.html"), 400

    user = db.session.query(User).filter_by(username=username).first()
    if user is None or user.disabled:
        crypto.derive_kek(recovery_key or "x", crypto.new_salt())     # equalise timing
        log_event(user.id if user else None, "RECOVERY", result="FAIL",
                  details="unknown or disabled account")
        flash(generic, "danger")
        return render_template("recover.html"), 401

    try:
        x_private, ed_private = crypto.unwrap_private_keys(
            user.recovery_wrapped_keys, crypto.derive_kek(recovery_key, user.recovery_salt))
    except crypto.CryptoError:
        log_event(user.id, "RECOVERY", result="FAIL", details="wrong recovery key")
        flash(generic, "danger")
        return render_template("recover.html"), 401

    # New password -> new KEK -> re-wrap; and rotate the recovery key.
    user.kek_salt = crypto.new_salt()
    user.wrapped_private_keys = crypto.wrap_private_keys(
        x_private, ed_private, crypto.derive_kek(new, user.kek_salt))
    user.password_hash = crypto.hash_password(new)

    new_recovery_key = crypto.generate_recovery_key()
    user.recovery_salt = crypto.new_salt()
    user.recovery_wrapped_keys = crypto.wrap_private_keys(
        x_private, ed_private,
        crypto.derive_kek(crypto.normalise_recovery_key(new_recovery_key), user.recovery_salt))

    user.failed_attempts, user.locked_until = 0, None
    db.session.commit()
    keystore.destroy_user(user.id)
    log_event(user.id, "RECOVERY", details="password reset with recovery key")

    response = make_response(render_template(
        "recovery_key.html", recovery_key=new_recovery_key, username=user.username,
        heading="Password reset"))
    response.headers["Cache-Control"] = "no-store"
    return response
