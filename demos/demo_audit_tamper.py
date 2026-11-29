"""
Attack demo #7 - Audit log tampering             [Member A: Crypto, Storage & Audit]

An insider with direct access to the database file (sqlite3) tries to hide
what happened: first by EDITING an audit row, then by DELETING one.
Expected: verify_chain() reports the first broken row in both cases.

Run:  python demos/demo_audit_tamper.py
"""
import sqlite3

from common import Browser, Demo
from app.audit import verify_chain

demo = Demo(7, "audit_tamper", "Audit log tampering",
            threat="Insider with database access edits or deletes audit rows to hide actions",
            asset="Integrity of the audit trail (accountability)")


def verify():
    with demo.app.app_context():
        return verify_chain()


def sql(*statements: str) -> None:
    """The attacker's tool: plain sqlite3 on the database file."""
    connection = sqlite3.connect(demo.db_path)
    try:
        for statement in statements:
            connection.execute(statement)
        connection.commit()
    finally:
        connection.close()


def show_rows(first: int, last: int) -> None:
    connection = sqlite3.connect(demo.db_path)
    print(f"       {'id':>3}  {'user':>4}  {'action':<18} {'result':<7} {'prev_hash':<14} entry_hash")
    for row in connection.execute(
            "SELECT id, user_id, action, result, prev_hash, entry_hash FROM audit_log "
            "WHERE id BETWEEN ? AND ? ORDER BY id", (first, last)):
        print(f"       {row[0]:>3}  {str(row[1]):>4}  {row[2]:<18} {row[3]:<7} "
              f"{row[4][:12]}..  {row[5][:12]}..")
    connection.close()


# Something worth hiding: carol probes alice's document twice.
carol = Browser(demo.app, "carol")
carol.get(f"/documents/{demo.ids['private_doc']}")
carol.get(f"/documents/{demo.ids['private_doc']}/download")
target_id = demo.last_audit_id() - 1          # carol's first PERMISSION_DENIED row

demo.section("BEFORE: the chain is intact")
show_rows(target_id - 2, target_id + 1)
before = verify()
demo.info(f"verify_chain(): ok={before.ok}, rows checked={before.rows_checked}")
demo.info(f"chain head: {before.head_hash}")
demo.check("verify_chain() reports OK", before.ok)

demo.section("ATTACK 1: edit a row through SQL")
demo.step(f"UPDATE audit_log SET result='OK', action='VIEW' WHERE id={target_id}")
try:
    sql(f"UPDATE audit_log SET result='OK', action='VIEW' WHERE id={target_id}")
    blocked = False
except sqlite3.IntegrityError as error:
    blocked = True
    demo.info(f"database refused: {error}")
demo.check("first defence: the append-only trigger blocks the UPDATE", blocked)

demo.step("the attacker has file access, so they drop the triggers and try again")
sql("DROP TRIGGER audit_log_no_update", "DROP TRIGGER audit_log_no_delete",
    f"UPDATE audit_log SET result='OK', action='VIEW' WHERE id={target_id}")
show_rows(target_id - 1, target_id + 1)
edited = verify()
demo.info(f"verify_chain(): ok={edited.ok}, first broken row={edited.broken_id}")
demo.info(f"reason: {edited.reason}")
demo.check(f"second defence: the hash chain flags row {target_id} as edited",
           not edited.ok and edited.broken_id == target_id and "edited" in edited.reason)

demo.step("the admin presses 'Verify audit integrity' in the web interface")
admin = Browser(demo.app, "admin")
page = admin.post("/admin/audit/verify", token_page="/admin/audit")
demo.http(admin, "POST", "/admin/audit/verify", page)
demo.check("the admin page shows 'Chain BROKEN at row'",
           f"Chain BROKEN at row {target_id}".encode() in page.data)

demo.section("ATTACK 2: delete a row instead")
demo.step("the attacker first puts the edited row back exactly as it was")
sql(f"UPDATE audit_log SET result='DENIED', action='PERMISSION_DENIED' WHERE id={target_id}")
restored = verify()
demo.info(f"verify_chain(): ok={restored.ok}  (original values -> original HMAC matches)")
demo.step(f"DELETE FROM audit_log WHERE id={target_id}")
sql(f"DELETE FROM audit_log WHERE id={target_id}")
show_rows(target_id - 1, target_id + 1)
deleted = verify()
demo.info(f"verify_chain(): ok={deleted.ok}, first broken row={deleted.broken_id}")
demo.info(f"reason: {deleted.reason}")
demo.check(f"the chain breaks at row {target_id + 1}, the row after the deleted one",
           restored.ok and not deleted.ok and deleted.broken_id == target_id + 1)

demo.section("AFTER: summary")
demo.check("an edited row is detected", not edited.ok)
demo.check("a deleted row is detected", not deleted.ok)

demo.finish("""
1. An attacker who has BOTH the database and AUDIT_KEY (.env) can recompute
   every HMAC and build a valid forged chain.
2. Deleting only the NEWEST rows leaves a shorter chain that still verifies.
Mitigation for both: copy the chain head hash (shown after each verification)
to a place the attacker cannot change, e.g. an off-site log or a printed
record. A stored head that no longer matches reveals the forgery.
The log gives accountability, not non-repudiation: entries are authenticated
by a server key, not signed by the user who acted.
""")
