"""
app/routes/documents.py  --  [Member A: Crypto & Storage]

Upload, list, view, download, replace and delete documents.

Every route that takes a document id is wrapped in @authorize(...), so the
ACL is checked on the server before any key is unwrapped. The upload is
encrypted in memory and only ciphertext is written to disk.
"""
from __future__ import annotations

import io

from flask import (Blueprint, abort, flash, g, redirect, render_template, request,
                   send_file, url_for)
from flask_login import current_user, login_required
from werkzeug.utils import secure_filename

from .. import storage
from ..audit import log_event
from ..authz import SHAREABLE_ROLES, authorize, can, current_keys
from ..extensions import db
from ..models import Document, DocumentACL

bp = Blueprint("documents", __name__)

PREVIEW_CHARS = 2000


def _clean_filename(raw: str | None) -> str:
    """Strip directories and odd characters from the client-supplied name
    (it is attacker-controlled input), and cap its length."""
    name = secure_filename(raw or "")[:120]
    return name or "document"


def _read_upload() -> tuple[str, str, bytes] | None:
    """Read the uploaded file fully into memory: (filename, mime, bytes).
    Flask enforces MAX_CONTENT_LENGTH before this point (HTTP 413)."""
    upload = request.files.get("file")
    if upload is None or not upload.filename:
        return None
    data = upload.read()
    if not data:
        return None
    mime = (upload.mimetype or "application/octet-stream")[:100]
    return _clean_filename(upload.filename), mime, data


def render_detail(doc: Document, acl: DocumentACL, status: int = 200,
                  share_link: str | None = None, log_view: bool = False):
    """Decrypt + verify the document and render its page.

    Used by the detail view and by any action that needs to show the page
    again. Logs INTEGRITY_FAIL whenever verification fails.
    """
    keys = current_keys()
    dek = storage.get_dek(doc, current_user.id, keys.x25519_private)
    result = storage.open_document(doc, dek)

    if not result.ok:
        log_event(current_user.id, "INTEGRITY_FAIL", doc.id, "FAIL", details=result.reason)
    elif log_view:
        log_event(current_user.id, "VIEW", doc.id)

    preview = None
    if result.ok and doc.mime.startswith("text/"):
        # Jinja auto-escapes this, so document content cannot inject HTML/JS.
        preview = result.plaintext[:PREVIEW_CHARS * 4].decode("utf-8", "replace")[:PREVIEW_CHARS]

    shares = []
    if can(acl.role, "share"):
        shares = (db.session.query(DocumentACL)
                  .filter(DocumentACL.doc_id == doc.id, DocumentACL.role != "owner")
                  .order_by(DocumentACL.created_at).all())

    return render_template(
        "document.html", doc=doc, acl=acl, filename=storage.get_filename(doc, dek),
        integrity=result, preview=preview, shares=shares, share_link=share_link,
        shareable_roles=SHAREABLE_ROLES, can=can), status


# --------------------------------------------------------------------------
@bp.route("/")
@login_required
def dashboard():
    """My documents / Shared with me. Only rows from the user's own ACL are
    ever queried, so other users' documents cannot appear here."""
    keys = current_keys()
    rows = (db.session.query(DocumentACL, Document)
            .join(Document, Document.id == DocumentACL.doc_id)
            .filter(DocumentACL.user_id == current_user.id)
            .order_by(Document.created_at.desc()).all())

    mine, shared = [], []
    for acl, doc in rows:
        if acl.is_expired():
            continue
        dek = storage.get_dek(doc, current_user.id, keys.x25519_private)
        item = {"doc": doc, "acl": acl, "filename": storage.get_filename(doc, dek)}
        if acl.role == "owner":
            item["share_count"] = (db.session.query(DocumentACL)
                                   .filter(DocumentACL.doc_id == doc.id,
                                           DocumentACL.role != "owner").count())
            mine.append(item)
        else:
            shared.append(item)
    return render_template("dashboard.html", mine=mine, shared=shared)


@bp.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    if request.method == "POST":
        parsed = _read_upload()
        if parsed is None:
            flash("Choose a file that is not empty.", "danger")
            return render_template("upload.html"), 400
        filename, mime, data = parsed

        keys = current_keys()
        doc = storage.create_document(current_user, keys.ed25519_private, filename, mime, data)
        log_event(current_user.id, "UPLOAD", doc.id, details=f"size={doc.size}")
        flash("Document encrypted and stored.", "success")
        return redirect(url_for("documents.detail", doc_id=doc.id))
    return render_template("upload.html")


@bp.route("/documents/<doc_id>")
@authorize("read")
def detail(doc_id: str):
    return render_detail(g.doc, g.acl, log_view=True)


@bp.route("/documents/<doc_id>/download")
@authorize("read")
def download(doc_id: str):
    doc = g.doc
    keys = current_keys()
    dek = storage.get_dek(doc, current_user.id, keys.x25519_private)
    result = storage.open_document(doc, dek)
    if not result.ok:
        # Never hand out content that failed verification.
        flash("Download blocked: this document failed its integrity check.", "danger")
        return render_detail(doc, g.acl, status=409)

    log_event(current_user.id, "DOWNLOAD", doc.id)
    response = send_file(
        io.BytesIO(result.plaintext), mimetype=doc.mime, as_attachment=True,
        download_name=storage.get_filename(doc, dek), max_age=0)
    # Decrypted content must not be kept in browser or proxy caches.
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.route("/documents/<doc_id>/edit", methods=["POST"])
@authorize("edit")
def edit(doc_id: str):
    """Upload a new version (owner or editor). The new content is signed by
    the user who uploaded it."""
    doc = g.doc
    parsed = _read_upload()
    if parsed is None:
        flash("Choose a file that is not empty.", "danger")
        return redirect(url_for("documents.detail", doc_id=doc.id))
    _, mime, data = parsed

    keys = current_keys()
    dek = storage.get_dek(doc, current_user.id, keys.x25519_private)
    if dek is None:
        abort(409)
    doc.mime = mime
    storage.replace_content(doc, dek, current_user, keys.ed25519_private, data)
    log_event(current_user.id, "EDIT", doc.id, details=f"size={doc.size}")
    flash("New version encrypted, signed and stored.", "success")
    return redirect(url_for("documents.detail", doc_id=doc.id))


@bp.route("/documents/<doc_id>/delete", methods=["POST"])
@authorize("delete")
def delete(doc_id: str):
    storage.delete_document(g.doc)
    log_event(current_user.id, "DELETE", doc_id)
    flash("Document, its keys and its permissions were deleted.", "success")
    return redirect(url_for("documents.dashboard"))
