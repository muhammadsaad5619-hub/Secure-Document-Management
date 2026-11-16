"""
Attack demo #5 - Privilege misuse                [Member B: Auth & Access Control]

  a) bob is only a VIEWER but sends the POST requests of an owner
     (delete, share, revoke, replace content, rotate key, create link).
  b) a normal user opens the admin panel and tries an admin action.
  c) the ADMIN tries to read a user's document.
Expected: 403 (or 404 for the admin, who has no access at all) + audit rows.

Run:  python demos/demo_privilege_misuse.py
"""
from common import Browser, Demo

demo = Demo(5, "privilege_misuse", "Privilege misuse / privilege escalation",
            threat="A user performs actions above their role by sending requests directly",
            asset="alice's shared document, its ACL, and the admin functions")
doc_id = demo.ids["shared_doc"]
url = f"/documents/{doc_id}"
bob = Browser(demo.app, "bob")

demo.section("BEFORE: bob is a viewer")
page = bob.get(url)
demo.http(bob, "GET", url, page)
demo.check("bob can read the document (HTTP 200)", page.status_code == 200)
demo.check("the page shows bob no delete or share form (but hiding is not security)",
           b"Delete document" not in page.data and b"People with access" not in page.data)

demo.section("ATTACK a): viewer sends owner-only requests directly")
marker = demo.last_audit_id()
attempts = [
    ("delete the document", "/delete", {}, None),
    ("share it with carol", "/share", {"username": "carol", "role": "viewer", "expiry": "never"}, None),
    ("make himself an editor", "/share", {"username": "bob", "role": "editor", "expiry": "never"}, None),
    ("revoke the owner", "/revoke", {"user_id": demo.users["alice"]}, None),
    ("rotate the key", "/rotate", {}, None),
    ("create a share link", "/link", {}, None),
    ("replace the content", "/edit", {}, {"file": ("evil.txt", b"replaced by bob")}),
]
statuses = []
for label, suffix, data, files in attempts:
    demo.step(f"bob tries to {label}")
    response = bob.post(url + suffix, data, token_page=url, files=files)
    demo.http(bob, "POST", url + suffix, response)
    statuses.append(response.status_code)

demo.section("ATTACK b): normal user in the admin area")
carol = Browser(demo.app, "carol")
admin_statuses = []
for method, path in (("GET", "/admin/"), ("GET", "/admin/audit"), ("GET", "/admin/audit/verify")):
    response = carol.get(path)
    demo.http(carol, method, path, response)
    admin_statuses.append(response.status_code)
lock_path = f"/admin/users/{demo.users['alice']}/lock"
response = carol.post(lock_path)
demo.http(carol, "POST", lock_path, response)
admin_statuses.append(response.status_code)

demo.section("ATTACK c): the admin tries to read a user's document")
admin = Browser(demo.app, "admin")
admin_read = admin.get(url)
demo.http(admin, "GET", url, admin_read)
admin_download = admin.get(url + "/download")
demo.http(admin, "GET", url + "/download", admin_download)
denied = demo.audit_since(marker, "PERMISSION_DENIED")    # the 13 attack requests

demo.section("AFTER: expected vs actual")
demo.check("all 7 owner-only requests by the viewer are denied with HTTP 403",
           statuses == [403] * 7)
demo.check("all 4 admin requests by a normal user are denied with HTTP 403",
           admin_statuses == [403] * 4)
demo.check("the admin cannot open or download the document (HTTP 404)",
           admin_read.status_code == admin_download.status_code == 404)
alice = Browser(demo.app, "alice")
demo.check("the document still exists, verifies, and has its original content",
           b"Integrity verified" in alice.get(url).data
           and b"replaced by bob" not in alice.get(url + "/download").data)
demo.check("carol still has no access, bob is still only a viewer",
           carol.get(url).status_code == 404
           and bob.post(url + "/edit", {}, token_page=url,
                        files={"file": ("x.txt", b"x")}).status_code == 403)
demo.check("alice's account was not locked", alice.get("/").status_code == 200)

demo.step("audit log rows written by the attacks")
demo.show_audit(denied)
demo.check("every denied request was logged (7 + 4 + 2 = 13 rows)", len(denied) == 13)

demo.finish("""
The admin is still powerful by POLICY: an admin can lock any account (denial
of service to that user) and reads all audit metadata. The admin cannot read
documents because no DEK is wrapped for the admin's key. A malicious admin
with access to the server itself (code, memory) is outside what the web
application can prevent; that needs separation of duties and host hardening.
""")
