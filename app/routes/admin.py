"""
app/routes/admin.py  --  [Member C: Audit, UI, Integration]

Admin panel: user list, lock/unlock, audit viewer and chain verification.

The admin can see WHO did WHAT and WHEN (metadata), but there is no route
here that reads a document, and the admin has no wrapped DEK for other
users' documents. Separation of duties: operating the system does not give
access to its contents.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import func

from .. import keystore
from ..audit import ACTIONS, find_suspicious_activity, log_event, verify_chain
from ..authz import admin_required
from ..extensions import db
from ..models import AuditLog, Document, User

bp = Blueprint("admin", __name__, url_prefix="/admin")

PAGE_SIZE = 100


@bp.route("/")
@admin_required
def users():
    doc_counts = dict(db.session.query(Document.owner_id, func.count(Document.id))
                      .group_by(Document.owner_id).all())
    all_users = db.session.query(User).order_by(User.username).all()
    return render_template("admin_users.html", users=all_users, doc_counts=doc_counts,
                           suspicious=find_suspicious_activity(),
                           active_sessions=keystore.active_count())


def _set_lock(user_id: int, disabled: bool):
    user = db.session.get(User, user_id)
    if user is None:
        abort(404)
    if user.id == current_user.id:
        flash("You cannot lock your own account.", "warning")
        return redirect(url_for("admin.users"))

    user.disabled = disabled
    if not disabled:                      # unlocking also clears the automatic lockout
        user.locked_until = None
        user.failed_attempts = 0
    db.session.commit()

    ended = keystore.destroy_user(user.id) if disabled else 0
    verb = "locked" if disabled else "unlocked"
    log_event(current_user.id, "ADMIN_ACTION",
              details=f"{verb} user#{user.id}; sessions ended: {ended}")
    flash(f"Account {user.username} {verb}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/lock", methods=["POST"])
@admin_required
def lock_user(user_id: int):
    return _set_lock(user_id, True)


@bp.route("/users/<int:user_id>/unlock", methods=["POST"])
@admin_required
def unlock_user(user_id: int):
    return _set_lock(user_id, False)


def _parse_date(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        return None


def _audit_page(chain=None):
    """Audit viewer with filters. All filters go through the ORM, so they
    are bound parameters, never string-built SQL."""
    username = request.args.get("user", "").strip().lower()
    action = request.args.get("action", "")
    date_from = _parse_date(request.args.get("from", ""))
    date_to = _parse_date(request.args.get("to", ""))
    failures_only = request.args.get("failures") == "1"
    page = max(request.args.get("page", 1, type=int), 1)

    query = db.session.query(AuditLog)
    if username:
        user = db.session.query(User).filter_by(username=username).first()
        query = query.filter(AuditLog.user_id == (user.id if user else -1))
    if action in ACTIONS:
        query = query.filter(AuditLog.action == action)
    if date_from:
        query = query.filter(AuditLog.timestamp >= date_from.isoformat())
    if date_to:
        query = query.filter(AuditLog.timestamp < (date_to + timedelta(days=1)).isoformat())
    if failures_only:
        query = query.filter(AuditLog.result != "OK")

    total = query.count()
    rows = (query.order_by(AuditLog.id.desc())
            .offset((page - 1) * PAGE_SIZE).limit(PAGE_SIZE).all())
    usernames = dict(db.session.query(User.id, User.username).all())
    suspicious_ids = set()
    for finding in find_suspicious_activity():
        suspicious_ids.update(range(finding["first_id"], finding["last_id"] + 1))

    filters = {"user": username, "action": action, "from": request.args.get("from", ""),
               "to": request.args.get("to", ""), "failures": "1" if failures_only else ""}
    return render_template(
        "admin_audit.html", rows=rows, usernames=usernames, actions=ACTIONS,
        filters=filters, total=total, page=page,
        pages=max((total + PAGE_SIZE - 1) // PAGE_SIZE, 1),
        chain=chain, suspicious_ids=suspicious_ids,
        suspicious_actions=("LOGIN_FAIL", "PERMISSION_DENIED"))


@bp.route("/audit")
@admin_required
def audit():
    return _audit_page()


@bp.route("/audit/verify", methods=["GET", "POST"])
@admin_required
def audit_verify():
    """Recompute the HMAC hash chain and report the first broken row."""
    chain = verify_chain()
    outcome = "OK" if chain.ok else f"BROKEN at row {chain.broken_id}"
    log_event(current_user.id, "ADMIN_ACTION", result="OK" if chain.ok else "FAIL",
              details=f"audit chain verified: {outcome}; rows checked: {chain.rows_checked}")
    return _audit_page(chain=chain)
