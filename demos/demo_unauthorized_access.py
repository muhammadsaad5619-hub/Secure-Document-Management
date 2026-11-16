"""
Attack demo #1 - Unauthorized access            [Member B: Auth & Access Control]

carol has NO permission on alice's document but knows (or guesses) its URL.
Expected: 404 for carol and for an anonymous visitor, plus PERMISSION_DENIED
entries in the audit log.

Run:  python demos/demo_unauthorized_access.py
"""
from common import Browser, Demo

demo = Demo(1, "unauthorized_access", "Unauthorized access to a document",
            threat="A logged-in user opens a document that was never shared with them",
            asset="Confidentiality of alice's document 'salary_sheet_FAKE.txt'")
doc_id = demo.ids["private_doc"]
url = f"/documents/{doc_id}"

demo.section("BEFORE: the owner can open the document")
alice = Browser(demo.app, "alice")
response = alice.get(url)
demo.http(alice, "GET", url, response)
demo.check("alice (owner) gets HTTP 200", response.status_code == 200)

demo.section("ATTACK: carol requests the same URL")
carol = Browser(demo.app, "carol")
marker = demo.last_audit_id()

demo.step("carol opens the document page")
page = carol.get(url)
demo.http(carol, "GET", url, page)
demo.step("carol requests the download URL directly")
download = carol.get(url + "/download")
demo.http(carol, "GET", url + "/download", download)
demo.step("a visitor who is not logged in requests the document")
anonymous = Browser(demo.app)
anon = anonymous.get(url)
demo.http(anonymous, "GET", url, anon)
demo.info(f"redirected to: {anon.headers.get('Location')}")

demo.section("AFTER: expected vs actual")
demo.check("carol's page request is denied with HTTP 404", page.status_code == 404)
demo.check("carol's download request is denied with HTTP 404", download.status_code == 404)
demo.check("the response contains no document content",
           b"salary" not in page.data and b"Person A" not in download.data)
demo.check("the anonymous visitor is redirected to /login",
           anon.status_code == 302 and "/login" in anon.headers["Location"])

denied = demo.audit_since(marker, "PERMISSION_DENIED")
demo.step("audit log rows written by the attack")
demo.show_audit(denied)
demo.check("2 PERMISSION_DENIED rows name carol and the document",
           len(denied) == 2 and all(r.user_id == demo.users["carol"] and r.doc_id == doc_id
                                    for r in denied))

demo.finish("""
The check lives in the @authorize decorator. It protects a route only if the
route is decorated, so a new document route added without @authorize would be
unprotected. Mitigation: tests/test_access_control.py requests every route
as a user without access. 404 (not 403) is returned so an attacker cannot
tell whether a document id exists.
""")
