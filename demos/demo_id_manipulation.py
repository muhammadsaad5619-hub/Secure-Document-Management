"""
Attack demo #2 - Identifier manipulation (IDOR)  [Member B: Auth & Access Control]

bob is a legitimate viewer of ONE document. He changes the document id in
his request to the ids of alice's other documents.
Expected: every swapped request is denied on the server.

The same attack by hand with Burp Suite / DevTools: docs/burp_steps.md

Run:  python demos/demo_id_manipulation.py
"""
import uuid

from common import Browser, Demo

demo = Demo(2, "id_manipulation", "Identifier manipulation (IDOR)",
            threat="An authorised user swaps the document id in the URL to reach other files",
            asset="alice's private documents (salary sheet, board report)")
allowed, private, pdf = demo.ids["shared_doc"], demo.ids["private_doc"], demo.ids["pdf_doc"]
bob = Browser(demo.app, "bob")

demo.section("BEFORE: bob's legitimate request")
response = bob.get(f"/documents/{allowed}")
demo.http(bob, "GET", f"/documents/{allowed}", response)
demo.check("bob may read the document that was shared with him (HTTP 200)",
           response.status_code == 200)

demo.section("ATTACK: same session, document id swapped")
marker = demo.last_audit_id()
results = {}
targets = [
    ("alice's salary sheet", "GET", f"/documents/{private}"),
    ("alice's salary sheet (download)", "GET", f"/documents/{private}/download"),
    ("alice's board report (download)", "GET", f"/documents/{pdf}/download"),
    ("a random UUID that does not exist", "GET", f"/documents/{uuid.uuid4()}"),
    ("not a UUID at all", "GET", "/documents/1"),
]
for label, method, path in targets:
    demo.step(f"bob swaps the id -> {label}")
    results[label] = bob.get(path)
    demo.http(bob, method, path, results[label])

demo.step("bob swaps the id inside a POST (delete alice's salary sheet)")
post = bob.post(f"/documents/{private}/delete", token_page=f"/documents/{allowed}")
demo.http(bob, "POST", f"/documents/{private}/delete", post)

demo.section("AFTER: expected vs actual")
demo.check("every swapped GET is denied with HTTP 404",
           all(r.status_code == 404 for r in results.values()))
demo.check("the swapped POST is denied with HTTP 404", post.status_code == 404)
demo.check("an existing document and a non-existent id give the same status "
           "(ids cannot be probed)",
           results["alice's salary sheet"].status_code
           == results["a random UUID that does not exist"].status_code)
alice = Browser(demo.app, "alice")
demo.check("alice's salary sheet still exists and verifies",
           b"Integrity verified" in alice.get(f"/documents/{private}").data)

denied = demo.audit_since(marker, "PERMISSION_DENIED")
demo.step("audit log rows written by the attack")
demo.show_audit(denied)
demo.check("6 PERMISSION_DENIED rows were logged for bob",
           len(denied) == 6 and all(r.user_id == demo.users["bob"] for r in denied))

demo.finish("""
Document ids are random UUIDs, which makes them hard to guess, but that is
NOT the protection: ids leak through browser history, logs and shared links.
The protection is the server-side ACL lookup done for every request. The
project plan expected 403 here; we return 404 for "no access at all" so the
response does not confirm that the id exists. 403 is used when a user has
some access but not enough (see demo #5).
""")
