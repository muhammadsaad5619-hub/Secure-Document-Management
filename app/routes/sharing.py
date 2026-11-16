"""
app/routes/sharing.py  --  [Member B: Auth & Access Control]

Share, revoke, key rotation and signed expiring share links.

Sharing is done with keys, not with flags: the owner's session unwraps the
DEK and re-wraps it to the recipient's public key. Revoking deletes both the
ACL row and that wrapped key.
"""
from __future__ import annotations

from datetime import timedelta

from flask import (Blueprint, abort, current_app, flash, g, redirect, request, url_for)
from flask_login import current_user, login_required
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from .. import crypto, storage
from ..audit import log_event
from ..authz import SHAREABLE_ROLES, authorize, current_keys, get_active_acl
from ..extensions import db
from ..models import Document, User, utcnow
from .documents import render_detail

bp = Blueprint("sharing", __name__)

# Expiry choices offered in the share form: label -> lifetime (None = no expiry)
EXPIRY_CHOICES: dict[str, timedelta | None] = {
    "never": None,
    "1h": timedelta(hours=1),
    "1d": timedelta(days=1),
    "7d": timedelta(days=7),
}


def _link_serializer() -> URLSafeTimedSerializer:
    """Signs share-link tokens with SECRET_KEY (HMAC), so a token cannot be
    forged or altered. The salt keeps these tokens separate from any other
    token signed with the same key."""
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="sdms-share-link")


def _owner_dek(doc: Document) -> bytes:
    keys = current_keys()
    dek = storage.get_dek(doc, current_user.id, keys.x25519_private)
    if dek is None:
        abort(409)
    return dek


@bp.route("/documents/<doc_id>/share", methods=["POST"])
@authorize("share")
def share(doc_id: str):
    doc = g.doc
    username = request.form.get("username", "").strip().lower()
    role = request.form.get("role", "")
    expiry = request.form.get("expiry", "never")

    recipient = db.session.query(User).filter_by(username=username).first()
    if role not in SHAREABLE_ROLES or expiry not in EXPIRY_CHOICES:
        abort(400)                       # values not offered by the form
    if recipient is None or recipient.disabled:
        flash("No active user has that username.", "danger")
        return redirect(url_for("documents.detail", doc_id=doc.id))
    if recipient.id == doc.owner_id:
        flash("The owner already has full access.", "warning")
        return redirect(url_for("documents.detail", doc_id=doc.id))

    lifetime = EXPIRY_CHOICES[expiry]
    expires_at = utcnow() + lifetime if lifetime else None
    storage.share_document(doc, _owner_dek(doc), recipient, role, current_user, expires_at)
    log_event(current_user.id, "SHARE", doc.id,
              details=f"to=user#{recipient.id}; role={role}; expiry={expiry}")
    flash(f"Shared with {recipient.username} as {role}.", "success")
    return redirect(url_for("documents.detail", doc_id=doc.id))


@bp.route("/documents/<doc_id>/revoke", methods=["POST"])
@authorize("revoke")
def revoke(doc_id: str):
    doc = g.doc
    try:
        user_id = int(request.form.get("user_id", ""))
    except ValueError:
        abort(400)
    hard = request.form.get("hard") == "1"

    dek = _owner_dek(doc) if hard else None      # unwrap BEFORE changing anything
    if not storage.revoke_access(doc, user_id):
        flash("That user has no access to revoke.", "warning")
        return redirect(url_for("documents.detail", doc_id=doc.id))

    detail = f"user#{user_id}; soft revoke (ACL + wrapped key deleted)"
    if hard:
        try:
            rewrapped = storage.hard_revoke(doc, dek)
            detail = f"user#{user_id}; hard revoke (DEK rotated, {rewrapped} keys re-wrapped)"
        except crypto.CryptoError:
            flash("Access removed, but the key could not be rotated because the "
                  "document fails its integrity check.", "warning")
    log_event(current_user.id, "REVOKE", doc.id, details=detail)
    flash("Access revoked.", "success")
    return redirect(url_for("documents.detail", doc_id=doc.id))


@bp.route("/documents/<doc_id>/rotate", methods=["POST"])
@authorize("revoke")
def rotate(doc_id: str):
    """Rotate the DEK without removing anyone (used after a suspected key
    or account compromise)."""
    doc = g.doc
    try:
        rewrapped = storage.hard_revoke(doc, _owner_dek(doc))
    except crypto.CryptoError:
        flash("The key cannot be rotated because the document fails its integrity check.",
              "danger")
        return redirect(url_for("documents.detail", doc_id=doc.id))
    log_event(current_user.id, "REVOKE", doc.id,
              details=f"key rotation (DEK rotated, {rewrapped} keys re-wrapped)")
    flash("Document re-encrypted with a new key.", "success")
    return redirect(url_for("documents.detail", doc_id=doc.id))


@bp.route("/documents/<doc_id>/link", methods=["POST"])
@authorize("share")
def create_link(doc_id: str):
    """Create a signed link that is valid for 15 minutes.

    The link is a CONVENIENCE, not a permission: whoever opens it must still
    log in and must still be on the ACL. A leaked link is therefore useless
    to an outsider.
    """
    doc = g.doc
    token = _link_serializer().dumps({"doc": doc.id})
    link = url_for("sharing.open_link", token=token, _external=True)
    log_event(current_user.id, "LINK_CREATE", doc.id,
              details=f"valid for {current_app.config['SHARE_LINK_MAX_AGE'] // 60} minutes")
    return render_detail(doc, g.acl, share_link=link)


@bp.route("/s/<token>")
@login_required
def open_link(token: str):
    try:
        data = _link_serializer().loads(token, max_age=current_app.config["SHARE_LINK_MAX_AGE"])
        doc_id = str(data["doc"])
    except SignatureExpired:
        log_event(current_user.id, "PERMISSION_DENIED", None, "DENIED",
                  details="share link has expired")
        abort(404)
    except (BadSignature, KeyError, TypeError):
        log_event(current_user.id, "PERMISSION_DENIED", None, "DENIED",
                  details="share link signature is invalid")
        abort(404)

    # Valid signature is not enough: the ACL decides (so revocation kills old links).
    if db.session.get(Document, doc_id) is None or get_active_acl(current_user.id, doc_id) is None:
        log_event(current_user.id, "PERMISSION_DENIED", doc_id, "DENIED",
                  details="share link used without access to the document")
        abort(404)

    log_event(current_user.id, "LINK_USE", doc_id)
    return redirect(url_for("documents.detail", doc_id=doc_id))
