"""
app/extensions.py  --  [Member B: Auth, UI & Integration]

Flask extension objects are created here (not in app/__init__.py) so that
route modules can import them without circular imports.
"""
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect

db = SQLAlchemy()               # ORM -> parameterised queries (no SQL injection)
login_manager = LoginManager()  # tracks who is logged in
csrf = CSRFProtect()            # CSRF token required on every POST form
limiter = Limiter(key_func=get_remote_address)  # per-IP rate limiting
