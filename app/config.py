"""
app/config.py  --  [Member B: Auth, UI & Integration]

All settings in one place. Secrets are read from the .env file (which is
git-ignored) so that no real secret is ever committed to the repository.
"""
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


class Config:
    # --- secrets (from .env) -------------------------------------------------
    SECRET_KEY = os.environ.get("SECRET_KEY")   # signs cookies, CSRF tokens, share links
    AUDIT_KEY = os.environ.get("AUDIT_KEY")     # HMAC key of the audit hash chain

    # --- storage -------------------------------------------------------------
    SQLALCHEMY_DATABASE_URI = "sqlite:///" + str(BASE_DIR / "app.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    STORAGE_DIR = str(BASE_DIR / "storage")     # encrypted blobs only
    MAX_CONTENT_LENGTH = 10 * 1024 * 1024       # 10 MB upload limit (anti-DoS;
                                                # files are encrypted in memory)

    # --- session cookie hardening -------------------------------------------
    SESSION_COOKIE_HTTPONLY = True              # JavaScript cannot read it (XSS)
    SESSION_COOKIE_SAMESITE = "Strict"          # not sent on cross-site requests (CSRF)
    # Secure = HTTPS only. Must be off for http://127.0.0.1 demos, on in production.
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
    IDLE_TIMEOUT_SECONDS = 15 * 60              # keys are wiped after 15 idle minutes
    PENDING_2FA_SECONDS = 5 * 60                # time allowed to enter the TOTP code

    # --- brute-force protection ---------------------------------------------
    LOCKOUT_THRESHOLD = 5                       # failed logins before lockout
    LOCKOUT_MINUTES = 15
    LOGIN_RATE_LIMIT = "10 per minute"          # per IP address (flask-limiter)
    RATELIMIT_STORAGE_URI = "memory://"
    RATELIMIT_ENABLED = True

    # --- sharing -------------------------------------------------------------
    SHARE_LINK_MAX_AGE = 15 * 60                # signed share links live 15 minutes

    # --- policy ---------------------------------------------------------------
    PASSWORD_MIN_LENGTH = 10
    WTF_CSRF_ENABLED = True


class TestConfig(Config):
    """Used by pytest and the demo scripts' temporary apps. Paths are
    overridden per test so real data is never touched."""
    TESTING = True
    SECRET_KEY = "test-secret-key-not-for-production"
    AUDIT_KEY = "test-audit-key-not-for-production"
    WTF_CSRF_ENABLED = False     # tests post forms directly; CSRF has its own test
    RATELIMIT_ENABLED = False    # lockout logic is tested without the IP limiter
