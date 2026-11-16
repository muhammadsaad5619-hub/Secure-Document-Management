"""
Attack demo #6 - Access after revocation         [Member B: Auth & Access Control]

bob had viewer access. alice revokes it (hard revoke). bob then tries:
  1. refreshing the page in his STILL LOGGED-IN old session,
  2. the old share link,
  3. a brand-new login,
  4. decrypting the stored file with the DEK he saved while he had access.
Expected: all four fail.

Run:  python demos/demo_revocation.py
"""
import re

from common import PASSWORD, Browser, Demo
import seed as seed_module
from app import storage
from app.extensions import db
from app.models import Document, DocumentACL, User, WrappedKey

demo = Demo(6, "revocation", "Access after revocation",
            threat="A user whose access was removed keeps using old sessions, links or keys",
            asset="alice's document 'project_plan_FAKE.txt' after bob is revoked")
doc_id = demo.ids["shared_doc"]
url = f"/documents/{doc_id}"
bob_id = demo.users["bob"]
alice, bob = Browser(demo.app, "alice"), Browser(demo.app, "bob")


def key_rows() -> tuple[int, int]:
    with demo.app.app_context():
        return (db.session.query(DocumentACL).filter_by(doc_id=doc_id, user_id=bob_id).count(),
                db.session.query(WrappedKey).filter_by(doc_id=doc_id, user_id=bob_id).count())


demo.section("BEFORE: bob has access")
page = alice.post(url + "/link", token_page=url).get_data(as_text=True)
link = re.search(r'value="http://localhost(/s/[^"]+)"', page).group(1)
demo.info(f"alice creates a share link: {link[:38]}...")

first = bob.get(url)
demo.http(bob, "GET", url, first)
via_link = bob.get(link)
demo.http(bob, "GET", link[:30] + "...", via_link)
downloaded_copy = bob.get(url + "/download").data
demo.info(f"bob downloads the file while allowed ({len(downloaded_copy)} bytes kept by bob)")

with demo.app.app_context():        # a malicious bob also saves the raw document key
    bob_x_private, _ = seed_module.unlock_keys(db.session.get(User, bob_id), PASSWORD)
    saved_dek = storage.get_dek(db.session.get(Document, doc_id), bob_id, bob_x_private)
demo.info("bob also saves the document's DEK (possible only for a malicious client)")
demo.info(f"database rows for bob: ACL={key_rows()[0]}, wrapped DEK={key_rows()[1]}")
demo.check("before revocation bob can open the page and the link",
           first.status_code == 200 and via_link.status_code == 302)

demo.section("REVOCATION: alice revokes bob with 'hard revoke'")
marker = demo.last_audit_id()
response = alice.post(url + "/revoke", {"user_id": bob_id, "hard": "1"}, token_page=url)
demo.http(alice, "POST", url + "/revoke", response)
demo.show_audit(demo.audit_since(marker, "REVOKE"))

demo.section("ATTACK: bob tries to keep his access")
marker = demo.last_audit_id()
demo.step("1. bob refreshes the page in his old, still logged-in session")
refresh = bob.get(url)
demo.http(bob, "GET", url, refresh)
old_download = bob.get(url + "/download")
demo.http(bob, "GET", url + "/download", old_download)

demo.step("2. bob opens the old share link")
old_link = bob.get(link)
demo.http(bob, "GET", link[:30] + "...", old_link)

demo.step("3. bob logs in again from a new browser")
bob_again = Browser(demo.app, "bob")
new_login = bob_again.get(url)
demo.http(bob_again, "GET", url, new_login)

demo.step("4. bob uses the DEK he saved to decrypt the file now in storage/")
with demo.app.app_context():
    result = storage.open_document(db.session.get(Document, doc_id), saved_dek)
demo.info(f"decryption with the saved DEK: {'SUCCEEDED' if result.ok else 'failed - ' + result.reason}")

demo.section("AFTER: expected vs actual")
demo.check("old session: page and download denied with HTTP 404",
           refresh.status_code == 404 and old_download.status_code == 404)
demo.check("old share link denied with HTTP 404", old_link.status_code == 404)
demo.check("new login denied with HTTP 404", new_login.status_code == 404)
demo.check("bob's ACL row and wrapped DEK are deleted from the database", key_rows() == (0, 0))
demo.check("the DEK bob saved no longer decrypts the stored file (key was rotated)",
           not result.ok)
demo.check("alice still opens the document, and it verifies",
           b"Integrity verified" in alice.get(url).data)
demo.check("the document no longer appears on bob's dashboard",
           b"project_plan_FAKE" not in bob.get("/").data)
demo.step("audit log rows written by bob's attempts")
demo.show_audit(demo.audit_since(marker, "PERMISSION_DENIED"))

demo.finish(f"""
Revocation only works forwards. The copy bob downloaded while he had access
({len(downloaded_copy)} bytes) stays with bob, and nothing can recall it. A soft revoke
(without key rotation) deletes bob's wrapped key but leaves the file under
the old DEK, so a saved DEK plus a later storage leak would still open it;
hard revoke closes that gap at the cost of re-encrypting the file.
""")
