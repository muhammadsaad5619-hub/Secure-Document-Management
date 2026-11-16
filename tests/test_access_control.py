"""
tests/test_access_control.py  --  [Member B: Auth & Access Control]

IDOR, privilege escalation, revocation, expiry, share links, lockout,
sessions, recovery and TOTP.
"""
from __future__ import annotations

import io
import re
import time
from datetime import timedelta

import pyotp
import pytest

from app import keystore
from app.extensions import db
from app.models import DocumentACL, User, WrappedKey, utcnow
from app.routes.auth import create_user

from .conftest import PASSWORD, audit_rows, build_app, login, share, upload


def _without_csrf(page: bytes) -> bytes:
    """The CSRF token is random per page, so remove it before comparing pages."""
    return re.sub(rb'name="csrf_token" value="[^"]*"', b"", page)


def _new_user(app, name: str) -> str:
    """A throw-away account, so lockout tests do not affect alice/bob/carol."""
    with app.app_context():
        _, recovery_key = create_user(name, PASSWORD)
    return recovery_key


# ---------------------------------------------------------------- IDOR
def test_anonymous_user_is_sent_to_login(app, world):
    client = app.test_client()
    for path in ("/", "/upload", f"/documents/{world.ids['private_doc']}", "/admin/"):
        response = client.get(path)
        assert response.status_code == 302 and "/login" in response.headers["Location"]


def test_user_without_access_gets_404_and_audit_entry(world, as_user):
    carol, doc_id = as_user("carol"), world.ids["private_doc"]
    before = len(audit_rows(world.app, "PERMISSION_DENIED"))

    assert carol.get(f"/documents/{doc_id}").status_code == 404
    assert carol.get(f"/documents/{doc_id}/download").status_code == 404

    denied = audit_rows(world.app, "PERMISSION_DENIED")
    assert len(denied) == before + 2
    assert denied[-1].doc_id == doc_id and denied[-1].result == "DENIED"
    assert denied[-1].user_id == world.ids["users"]["carol"]


def test_existing_and_missing_documents_look_the_same(world, as_user):
    """No oracle: a real id the user cannot access == an id that does not exist."""
    carol = as_user("carol")
    real = carol.get(f"/documents/{world.ids['private_doc']}")
    fake = carol.get("/documents/00000000-0000-4000-8000-000000000000")
    assert real.status_code == fake.status_code == 404
    assert _without_csrf(real.data) == _without_csrf(fake.data)


def test_id_manipulation_by_viewer_is_denied(world, as_user):
    """bob may read ONE document; swapping the id to another one must fail."""
    bob = as_user("bob")
    assert bob.get(f"/documents/{world.ids['shared_doc']}").status_code == 200
    assert bob.get(f"/documents/{world.ids['private_doc']}").status_code == 404
    assert bob.get(f"/documents/{world.ids['pdf_doc']}/download").status_code == 404


def test_dashboard_lists_only_own_and_shared_documents(as_user):
    bob_page = as_user("bob").get("/").data
    assert b"project_plan_FAKE.txt" in bob_page
    assert b"salary_sheet_FAKE.txt" not in bob_page
    carol_page = as_user("carol").get("/").data
    assert b"project_plan_FAKE.txt" not in carol_page


# ---------------------------------------------------------------- privilege escalation
def test_viewer_cannot_delete_share_revoke_or_edit(world, as_user):
    bob, doc_id = as_user("bob"), world.ids["shared_doc"]
    users = world.ids["users"]
    attempts = [
        bob.post(f"/documents/{doc_id}/delete"),
        bob.post(f"/documents/{doc_id}/share", data={"username": "carol", "role": "viewer"}),
        bob.post(f"/documents/{doc_id}/share", data={"username": "bob", "role": "editor"}),
        bob.post(f"/documents/{doc_id}/revoke", data={"user_id": users["alice"]}),
        bob.post(f"/documents/{doc_id}/rotate"),
        bob.post(f"/documents/{doc_id}/link"),
        bob.post(f"/documents/{doc_id}/edit", data={"file": (io.BytesIO(b"x"), "x.txt")},
                 content_type="multipart/form-data"),
    ]
    assert [r.status_code for r in attempts] == [403] * 7

    # Nothing changed: the document is intact and carol still has no access.
    assert bob.get(f"/documents/{doc_id}").status_code == 200
    assert as_user("carol").get(f"/documents/{doc_id}").status_code == 404
    last = audit_rows(world.app, "PERMISSION_DENIED")[-2]
    assert "role=viewer is not allowed" in last.details


def test_editor_can_edit_but_not_delete_or_share(as_user):
    alice, bob = as_user("alice"), as_user("bob")
    doc_id = upload(alice)
    share(alice, doc_id, "bob", role="editor")
    assert bob.post(f"/documents/{doc_id}/delete").status_code == 403
    assert bob.post(f"/documents/{doc_id}/share",
                    data={"username": "carol", "role": "viewer"}).status_code == 403


def test_share_form_rejects_owner_role_and_unknown_user(as_user):
    alice = as_user("alice")
    doc_id = upload(alice)
    assert alice.post(f"/documents/{doc_id}/share",
                      data={"username": "bob", "role": "owner"}).status_code == 400
    share(alice, doc_id, "nobody_here")
    assert as_user("bob").get(f"/documents/{doc_id}").status_code == 404


def test_normal_user_cannot_open_admin_pages(world, as_user):
    bob = as_user("bob")
    users = world.ids["users"]
    assert bob.get("/admin/").status_code == 403
    assert bob.get("/admin/audit").status_code == 403
    assert bob.get("/admin/audit/verify").status_code == 403
    assert bob.post(f"/admin/users/{users['alice']}/lock").status_code == 403
    assert "admin area" in audit_rows(world.app, "PERMISSION_DENIED")[-1].details


def test_admin_cannot_read_other_users_documents(world, as_user):
    admin = as_user("admin")
    assert admin.get("/admin/").status_code == 200
    assert admin.get(f"/documents/{world.ids['private_doc']}").status_code == 404
    assert admin.get(f"/documents/{world.ids['private_doc']}/download").status_code == 404
    assert b"salary_sheet_FAKE" not in admin.get("/").data
    with world.app.app_context():       # and holds no key for them either
        assert db.session.query(WrappedKey).filter_by(
            user_id=world.ids["users"]["admin"]).count() == 0


def test_admin_lock_ends_sessions_and_blocks_login(world, as_user):
    _new_user(world.app, "erin")
    erin, admin = as_user("erin"), as_user("admin")
    with world.app.app_context():
        erin_id = db.session.query(User).filter_by(username="erin").one().id
    assert erin.get("/").status_code == 200

    assert admin.post(f"/admin/users/{erin_id}/lock").status_code == 302
    assert erin.get("/").status_code == 302                       # live session ended
    assert world.app.test_client().post(
        "/login", data={"username": "erin", "password": PASSWORD}).status_code == 401

    admin.post(f"/admin/users/{erin_id}/unlock")
    assert as_user("erin").get("/").status_code == 200
    assert "locked user#" in audit_rows(world.app, "ADMIN_ACTION")[-2].details


# ---------------------------------------------------------------- revocation / expiry
def test_revocation_removes_acl_and_wrapped_key(world, as_user):
    alice, bob = as_user("alice"), as_user("bob")
    bob_id = world.ids["users"]["bob"]
    doc_id = upload(alice, "revoke_FAKE.txt")
    share(alice, doc_id, "bob")
    assert bob.get(f"/documents/{doc_id}").status_code == 200      # access works first

    assert alice.post(f"/documents/{doc_id}/revoke", data={"user_id": bob_id}).status_code == 302

    # The SAME logged-in session loses access immediately (checked per request).
    assert bob.get(f"/documents/{doc_id}").status_code == 404
    assert bob.get(f"/documents/{doc_id}/download").status_code == 404
    with world.app.app_context():
        assert db.session.query(WrappedKey).filter_by(doc_id=doc_id, user_id=bob_id).count() == 0
        assert db.session.query(DocumentACL).filter_by(doc_id=doc_id, user_id=bob_id).count() == 0
    assert audit_rows(world.app, "REVOKE")[-1].doc_id == doc_id


def test_owner_cannot_be_revoked(world, as_user):
    alice = as_user("alice")
    doc_id = upload(alice)
    alice.post(f"/documents/{doc_id}/revoke", data={"user_id": world.ids["users"]["alice"]})
    assert alice.get(f"/documents/{doc_id}").status_code == 200


def test_expired_share_is_denied_and_cleaned_up(world, as_user):
    alice, bob = as_user("alice"), as_user("bob")
    bob_id = world.ids["users"]["bob"]
    doc_id = upload(alice, "expiry_FAKE.txt")
    share(alice, doc_id, "bob", expiry="1h")
    assert bob.get(f"/documents/{doc_id}").status_code == 200

    with world.app.app_context():       # move the clock: the share ended a minute ago
        acl = db.session.query(DocumentACL).filter_by(doc_id=doc_id, user_id=bob_id).one()
        acl.expires_at = utcnow() - timedelta(minutes=1)
        db.session.commit()

    assert bob.get(f"/documents/{doc_id}").status_code == 404
    assert b"expiry_FAKE.txt" not in bob.get("/").data
    with world.app.app_context():
        assert db.session.query(WrappedKey).filter_by(doc_id=doc_id, user_id=bob_id).count() == 0


# ---------------------------------------------------------------- share links
def _make_link(client, doc_id: str) -> str:
    page = client.post(f"/documents/{doc_id}/link").data.decode()
    return re.search(r'value="http://localhost(/s/[^"]+)"', page).group(1)


def test_share_link_needs_login_and_acl(world, as_user):
    alice, bob, carol = as_user("alice"), as_user("bob"), as_user("carol")
    doc_id = upload(alice, "link_FAKE.txt")
    share(alice, doc_id, "bob")
    link = _make_link(alice, doc_id)

    assert "/login" in world.app.test_client().get(link).headers["Location"]   # not logged in
    assert bob.get(link).headers["Location"].endswith(f"/documents/{doc_id}")  # on the ACL
    assert carol.get(link).status_code == 404                                  # not on the ACL

    alice.post(f"/documents/{doc_id}/revoke", data={"user_id": world.ids["users"]["bob"]})
    assert bob.get(link).status_code == 404                                    # old link is dead


def test_share_link_tampered_or_expired_is_rejected(world, as_user, monkeypatch):
    alice = as_user("alice")
    doc_id = upload(alice)
    link = _make_link(alice, doc_id)

    assert alice.get(link[:-3] + "AAA").status_code == 404
    assert alice.get("/s/not-a-token").status_code == 404

    monkeypatch.setitem(world.app.config, "SHARE_LINK_MAX_AGE", 1)
    time.sleep(2.1)
    assert alice.get(link).status_code == 404
    assert "expired" in audit_rows(world.app, "PERMISSION_DENIED")[-1].details


# ---------------------------------------------------------------- authentication
def test_login_error_is_identical_for_unknown_user_and_wrong_password(app):
    client = app.test_client()
    unknown = client.post("/login", data={"username": "no_such_user", "password": "whatever123"})
    wrong = client.post("/login", data={"username": "carol", "password": "wrong-password"})
    assert unknown.status_code == wrong.status_code == 401
    assert _without_csrf(unknown.data) == _without_csrf(wrong.data)


def test_lockout_after_five_failures(world):
    _new_user(world.app, "dave")
    client = world.app.test_client()
    for _ in range(5):
        assert client.post("/login", data={"username": "dave", "password": "wrong-password"}
                           ).status_code == 401

    # Even the CORRECT password is refused while locked.
    assert client.post("/login", data={"username": "dave", "password": PASSWORD}).status_code == 401
    with world.app.app_context():
        dave = db.session.query(User).filter_by(username="dave").one()
        assert dave.is_locked() and dave.locked_until > utcnow() + timedelta(minutes=14)
        dave_id = dave.id
        dave.locked_until = utcnow() - timedelta(seconds=1)     # 15 minutes later...
        db.session.commit()
    assert audit_rows(world.app, "LOCKOUT")[-1].user_id == dave_id
    assert client.post("/login", data={"username": "dave", "password": PASSWORD}).status_code == 302


def test_register_validates_input(app):
    client = app.test_client()
    short = client.post("/register", data={"username": "frank", "password": "short",
                                           "confirm": "short"})
    taken = client.post("/register", data={"username": "alice", "password": PASSWORD,
                                           "confirm": PASSWORD})
    assert short.status_code == taken.status_code == 400
    ok = client.post("/register", data={"username": "frank", "password": PASSWORD,
                                        "confirm": PASSWORD})
    assert ok.status_code == 200 and b"Save this recovery key now" in ok.data
    assert ok.headers["Cache-Control"] == "no-store"


def test_session_cookie_flags_and_no_keys_in_cookie(app):
    client = app.test_client()
    response = client.post("/login", data={"username": "carol", "password": PASSWORD})
    cookie = response.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert len(cookie) < 600        # a session id, not key material


def test_secure_cookie_flag_can_be_enabled(tmp_path):
    secure_app = build_app(tmp_path, SESSION_COOKIE_SECURE=True)
    with secure_app.app_context():
        create_user("zoe", PASSWORD)
    response = secure_app.test_client().post("/login", data={"username": "zoe", "password": PASSWORD})
    assert "Secure" in response.headers["Set-Cookie"]


def test_logout_wipes_keys_and_ends_session(as_user):
    carol = as_user("carol")
    before = keystore.active_count()
    assert carol.post("/logout").status_code == 302
    assert keystore.active_count() == before - 1
    assert "/login" in carol.get("/").headers["Location"]


def test_idle_timeout_ends_session(world, as_user, monkeypatch):
    carol = as_user("carol")
    assert carol.get("/").status_code == 200
    monkeypatch.setitem(world.app.config, "IDLE_TIMEOUT_SECONDS", -1)   # "15 minutes passed"
    response = carol.get("/")
    assert response.status_code == 302 and "/login" in response.headers["Location"]
    assert "idle timeout" in audit_rows(world.app, "LOGOUT")[-1].details


def test_session_id_changes_on_every_login(app):
    def session_cookie(client):
        return client.post("/login", data={"username": "carol", "password": PASSWORD}
                           ).headers["Set-Cookie"].split(";")[0]
    assert session_cookie(app.test_client()) != session_cookie(app.test_client())


def test_csrf_token_is_required(tmp_path):
    csrf_app = build_app(tmp_path, WTF_CSRF_ENABLED=True)
    response = csrf_app.test_client().post("/login", data={"username": "a", "password": "b"})
    assert response.status_code == 400 and b"CSRF" in response.data


def test_security_headers_are_set(app):
    headers = app.test_client().get("/login").headers
    assert "default-src 'self'" in headers["Content-Security-Policy"]
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cache-Control"] == "no-store"


def test_open_redirect_is_blocked(app):
    client = app.test_client()
    client.get("/login?next=//evil.example/steal")
    response = client.post("/login", data={"username": "carol", "password": PASSWORD})
    assert response.headers["Location"] == "/"


# ---------------------------------------------------------------- password change / recovery
def test_password_change_rewraps_keys_and_keeps_documents(world):
    _new_user(world.app, "gina")
    gina = login(world.app, "gina")
    other_session = login(world.app, "gina")
    doc_id = upload(gina, "gina_FAKE.txt", b"gina data")

    new_password = "New-Password-456"
    assert gina.post("/account/password", data={
        "current_password": "wrong", "new_password": new_password, "confirm": new_password,
    }).status_code == 302
    assert login(world.app, "gina").get("/").status_code == 200     # still the old password

    gina.post("/account/password", data={
        "current_password": PASSWORD, "new_password": new_password, "confirm": new_password})
    assert other_session.get("/").status_code == 302                 # other sessions ended
    assert world.app.test_client().post(
        "/login", data={"username": "gina", "password": PASSWORD}).status_code == 401
    fresh = login(world.app, "gina", new_password)
    assert fresh.get(f"/documents/{doc_id}/download").data == b"gina data"


def test_recovery_key_resets_password_and_rotates(world):
    recovery_key = _new_user(world.app, "hana")
    doc_id = upload(login(world.app, "hana"), "hana_FAKE.txt", b"hana data")
    client = world.app.test_client()
    form = {"username": "hana", "new_password": "Recovered-Pass-789", "confirm": "Recovered-Pass-789"}

    bad = client.post("/recover", data={**form, "recovery_key": "AAAA-BBBB-CCCC-DDDD"})
    assert bad.status_code == 401

    good = client.post("/recover", data={**form, "recovery_key": recovery_key.lower()})
    assert good.status_code == 200 and b"Save this recovery key now" in good.data

    recovered = login(world.app, "hana", "Recovered-Pass-789")
    assert recovered.get(f"/documents/{doc_id}/download").data == b"hana data"
    # The old recovery key was replaced and no longer works.
    assert client.post("/recover", data={**form, "recovery_key": recovery_key}).status_code == 401


# ---------------------------------------------------------------- TOTP
def test_totp_login_and_replay_protection(world):
    _new_user(world.app, "ivan")
    ivan = login(world.app, "ivan")
    ivan.post("/account/2fa/setup")
    with world.app.app_context():
        user = db.session.query(User).filter_by(username="ivan").one()
        secret = user.totp_secret
        assert user.totp_enabled is False
    totp = pyotp.TOTP(secret)

    assert ivan.post("/account/2fa/enable", data={"code": "000000"}).status_code == 302
    ivan.post("/account/2fa/enable", data={"code": totp.at(time.time() - 30)})
    with world.app.app_context():
        assert db.session.query(User).filter_by(username="ivan").one().totp_enabled is True

    # Password alone no longer logs in: the user lands on the 2FA page.
    client = world.app.test_client()
    step1 = client.post("/login", data={"username": "ivan", "password": PASSWORD})
    assert step1.headers["Location"].endswith("/login/2fa")
    assert "/login" in client.get("/").headers["Location"]           # not logged in yet

    assert client.post("/login/2fa", data={"code": "123456"}).status_code == 401
    code = totp.now()
    assert client.post("/login/2fa", data={"code": code}).status_code == 302
    assert client.get("/").status_code == 200

    # The SAME code cannot be used again from another browser.
    replay = world.app.test_client()
    replay.post("/login", data={"username": "ivan", "password": PASSWORD})
    assert replay.post("/login/2fa", data={"code": code}).status_code == 401
