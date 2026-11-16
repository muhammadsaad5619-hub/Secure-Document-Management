"""
app/authz.py  --  [Member B: Auth & Access Control]

ONE place where every access decision is made (complete mediation).

Hybrid model:
  * RBAC for system roles:  admin | user        -> who may open /admin
  * DAC per document (ACL): owner | editor | viewer -> what they may do

Rules that matter for the attack demos:
  * DENY BY DEFAULT: no ACL row means no access.
  * Checks run on the SERVER for every request. Hiding a button in the HTML
    is never treated as protection.
  * The admin role gives NO document permissions. Admins manage accounts and
    read the audit log; they hold no wrapped DEK, so they could not decrypt a
    document even if this check had a bug (defence in depth).
"""
from __future__ import annotations

from functools import wraps

from flask import abort, current_app, g, session
from flask_login import current_user

from . import keystore
from .audit import log_event
from .extensions import db, login_manager
from .models import Document, DocumentACL, WrappedKey

# The permission matrix. Anything not listed here is forbidden.
PERMISSIONS: dict[str, frozenset[str]] = {
    "owner": frozenset({"read", "edit", "share", "revoke", "delete"}),
    "editor": frozenset({"read", "edit"}),
    "viewer": frozenset({"read"}),
}
SHAREABLE_ROLES = ("viewer", "editor")   # ownership itself cannot be shared


def can(role: str, action: str) -> bool:
    return action in PERMISSIONS.get(role, frozenset())


def get_active_acl(user_id: int, doc_id: str) -> DocumentACL | None:
    """The user's ACL row for this document, or None.

    An EXPIRED row counts as no access, and is cleaned up together with the
    user's wrapped DEK so the expired user also loses the key material.
    """
    acl = (db.session.query(DocumentACL)
           .filter_by(doc_id=doc_id, user_id=user_id).first())
    if acl is None:
        return None
    if acl.is_expired():
        db.session.query(WrappedKey).filter_by(doc_id=doc_id, user_id=user_id).delete()
        db.session.delete(acl)
        db.session.commit()
        return None
    return acl


def authorize(action: str):
    """Decorator for EVERY document route:  @authorize("read") etc.

    The route must have a `doc_id` URL parameter. On success the document and
    the caller's ACL row are available as g.doc and g.acl.

    Failure responses:
      * 404 when the user has no access at all. "Does not exist" and "exists
        but is not yours" look identical, so document ids cannot be probed.
      * 403 when the user can read the document but their role does not allow
        this action (e.g. a viewer trying to delete).
    Both cases write PERMISSION_DENIED to the audit log.
    """
    if not any(action in allowed for allowed in PERMISSIONS.values()):
        raise ValueError(f"unknown action: {action}")   # catches typos at import time

    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated:
                return login_manager.unauthorized()

            doc_id = str(kwargs.get("doc_id", ""))
            doc = db.session.get(Document, doc_id)
            acl = get_active_acl(current_user.id, doc_id) if doc is not None else None

            if doc is None or acl is None:
                log_event(current_user.id, "PERMISSION_DENIED", doc_id, "DENIED",
                          details=f"action={action}; no access to document")
                abort(404)
            if not can(acl.role, action):
                log_event(current_user.id, "PERMISSION_DENIED", doc_id, "DENIED",
                          details=f"action={action}; role={acl.role} is not allowed")
                abort(403)

            g.doc, g.acl = doc, acl
            return view(*args, **kwargs)
        return wrapper
    return decorator


def admin_required(view):
    """RBAC check for the admin area. Normal users get 403 + an audit entry."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated:
            return login_manager.unauthorized()
        if not current_user.is_admin:
            log_event(current_user.id, "PERMISSION_DENIED", None, "DENIED",
                      details="admin area requested by non-admin")
            abort(403)
        return view(*args, **kwargs)
    return wrapper


def current_keys() -> keystore.SessionKeys:
    """Unwrapped private keys of the logged-in user (from server memory).

    The before_request hook in app/__init__.py already guarantees a live
    entry for every authenticated request; the 401 is a safety net.
    """
    entry = keystore.get(session.get("sid"),
                         current_app.config["IDLE_TIMEOUT_SECONDS"], touch=False)
    if entry is None or entry.pending_2fa or entry.user_id != current_user.id:
        abort(401)
    return entry
