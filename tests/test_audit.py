"""
tests/test_audit.py  --  [Member A: Crypto, Storage & Audit]

The HMAC hash chain must detect edited, deleted and reordered rows, and the
log must never contain secrets.
"""
from __future__ import annotations

import sqlite3

import pytest

from app.audit import GENESIS_HASH, find_suspicious_activity, log_event, verify_chain
from app.extensions import db
from app.models import AuditLog

from .conftest import PASSWORD, audit_rows, build_app, login


@pytest.fixture
def audit_app(tmp_path):
    """A private app with 6 audit rows, so tampering here cannot disturb the
    other tests."""
    app = build_app(tmp_path)
    with app.app_context():
        for number in range(1, 7):
            log_event(number, "UPLOAD", f"doc-{number}", ip="127.0.0.1", details=f"event {number}")
    return app


def _raw_sql(app, *statements: str) -> None:
    """Act like an attacker with direct access to the database file."""
    path = app.config["SQLALCHEMY_DATABASE_URI"].replace("sqlite:///", "")
    connection = sqlite3.connect(path)
    try:
        for statement in statements:
            connection.execute(statement)
        connection.commit()
    finally:
        connection.close()


DROP_TRIGGERS = ("DROP TRIGGER audit_log_no_update", "DROP TRIGGER audit_log_no_delete")


def test_chain_is_valid_and_linked(audit_app):
    with audit_app.app_context():
        rows = db.session.query(AuditLog).order_by(AuditLog.id).all()
        assert rows[0].prev_hash == GENESIS_HASH
        for previous, current in zip(rows, rows[1:]):
            assert current.prev_hash == previous.entry_hash
        result = verify_chain()
        assert result.ok and result.rows_checked == 6 and result.broken_id is None
        assert result.head_hash == rows[-1].entry_hash


def test_empty_log_is_valid(tmp_path):
    with build_app(tmp_path).app_context():
        result = verify_chain()
        assert result.ok and result.rows_checked == 0 and result.head_hash == GENESIS_HASH


def test_database_triggers_block_update_and_delete(audit_app):
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        _raw_sql(audit_app, "UPDATE audit_log SET details = 'changed' WHERE id = 3")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        _raw_sql(audit_app, "DELETE FROM audit_log WHERE id = 3")
    with audit_app.app_context():
        assert verify_chain().ok


def test_edited_row_is_detected(audit_app):
    _raw_sql(audit_app, *DROP_TRIGGERS,
             "UPDATE audit_log SET user_id = 99, details = 'nothing happened' WHERE id = 3")
    with audit_app.app_context():
        result = verify_chain()
        assert not result.ok and result.broken_id == 3 and result.rows_checked == 2
        assert "edited" in result.reason


def test_deleted_row_is_detected(audit_app):
    _raw_sql(audit_app, *DROP_TRIGGERS, "DELETE FROM audit_log WHERE id = 4")
    with audit_app.app_context():
        result = verify_chain()
        assert not result.ok and result.broken_id == 5      # first row after the gap
        assert "deleted" in result.reason


def test_reordered_rows_are_detected(audit_app):
    _raw_sql(audit_app, *DROP_TRIGGERS,
             "UPDATE audit_log SET id = 100 WHERE id = 2",
             "UPDATE audit_log SET id = 2 WHERE id = 3",
             "UPDATE audit_log SET id = 3 WHERE id = 100")
    with audit_app.app_context():
        result = verify_chain()
        assert not result.ok and result.broken_id == 2


def test_recomputing_hashes_without_the_key_fails(audit_app):
    """An attacker edits a row and 'fixes' its hash with a plain SHA-256.
    Without AUDIT_KEY they cannot produce the correct HMAC."""
    import hashlib
    forged = hashlib.sha256(b"attacker guess").hexdigest()
    _raw_sql(audit_app, *DROP_TRIGGERS,
             f"UPDATE audit_log SET details = 'forged', entry_hash = '{forged}' WHERE id = 6")
    with audit_app.app_context():
        result = verify_chain()
        assert not result.ok and result.broken_id == 6


def test_chain_with_wrong_key_does_not_verify(audit_app):
    audit_app.config["AUDIT_KEY"] = "a-different-key-that-is-long-enough-123"
    with audit_app.app_context():
        assert verify_chain().broken_id == 1


def test_unknown_action_is_rejected(audit_app):
    with audit_app.app_context():
        with pytest.raises(ValueError):
            log_event(1, "MADE_UP_ACTION")


def test_log_never_contains_passwords_or_keys(world, as_user):
    as_user("carol").post("/logout")
    world.app.test_client().post("/login", data={"username": "carol", "password": "Wrong@99999"})
    for row in audit_rows(world.app):
        text = f"{row.details} {row.action} {row.doc_id}"
        assert PASSWORD not in text and "Wrong@99999" not in text
    actions = {row.action for row in audit_rows(world.app)}
    assert {"REGISTER", "UPLOAD", "SHARE", "LOGIN_OK", "LOGIN_FAIL", "LOGOUT"} <= actions


def test_suspicious_activity_is_flagged(tmp_path):
    app = build_app(tmp_path)
    with app.app_context():
        for _ in range(4):
            log_event(7, "LOGIN_FAIL", result="FAIL", ip="10.0.0.5")
        for _ in range(2):
            log_event(8, "PERMISSION_DENIED", result="DENIED", ip="10.0.0.6")
        assert find_suspicious_activity() == []          # below both thresholds

        log_event(7, "LOGIN_FAIL", result="FAIL", ip="10.0.0.5")
        log_event(8, "PERMISSION_DENIED", result="DENIED", ip="10.0.0.6")
        found = {(f["actor"], f["action"], f["count"]) for f in find_suspicious_activity()}
        assert found == {("user #7", "LOGIN_FAIL", 5), ("user #8", "PERMISSION_DENIED", 3)}


def test_admin_verify_endpoint_and_filters(world):
    admin = login(world.app, "admin")
    page = admin.post("/admin/audit/verify")
    assert page.status_code == 200 and b"Chain intact" in page.data

    filtered = admin.get("/admin/audit?action=SHARE&user=alice")
    assert filtered.status_code == 200 and b"SHARE" in filtered.data
    failures = admin.get("/admin/audit?failures=1&from=2020-01-01&to=2099-01-01")
    assert failures.status_code == 200 and b"badge text-bg-success" not in failures.data
    assert "audit chain verified: OK" in audit_rows(world.app, "ADMIN_ACTION")[-1].details
