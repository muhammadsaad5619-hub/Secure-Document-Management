"""
seed.py  --  [Member B: Auth, UI & Integration]

Create the test accounts and sample documents used by the attack demos.

    python seed.py            create the data (refuses if data already exists)
    python seed.py --reset    wipe the database and storage/ first

ALL DATA HERE IS FAKE. The shared password is for local demos only.

    alice  - owns 3 documents
    bob    - viewer on ONE of alice's documents
    carol  - no access to anything
    admin  - system administrator (no document access)
"""
from __future__ import annotations

import sys
from pathlib import Path

from app import create_app, crypto, storage
from app.audit import install_append_only_triggers, log_event
from app.extensions import db
from app.models import User
from app.routes.auth import create_user

TEST_PASSWORD = "Test@12345"
USERS = [("alice", "user"), ("bob", "user"), ("carol", "user"), ("admin", "admin")]


def fake_pdf(lines: list[str]) -> bytes:
    """Build a tiny valid one-page PDF by hand (no extra library needed)."""
    text = "BT /F1 14 Tf 60 760 Td 18 TL " + " ".join(
        f"({line}) Tj T*" for line in lines) + " ET"
    objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        "/Resources << /Font << /F1 5 0 R >> >> >>",
        f"<< /Length {len(text)} >>\nstream\n{text}\nendstream",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = "%PDF-1.4\n"
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n{body}\nendobj\n"
    xref_at = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n"
    out += "".join(f"{offset:010d} 00000 n \n" for offset in offsets)
    out += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n"
    return out.encode("ascii")


SAMPLE_DOCS = [
    ("project_plan_FAKE.txt", "text/plain",
     b"FAKE TEST DATA - CS3002 demo document\n\n"
     b"Project plan (shared with bob as viewer)\n"
     b"1. Build the secure document system\n2. Run the seven attack demos\n3. Write the report\n"),
    ("salary_sheet_FAKE.txt", "text/plain",
     b"FAKE TEST DATA - CS3002 demo document\n\n"
     b"Name, Monthly salary (invented numbers)\nPerson A, 100000\nPerson B, 120000\n"
     b"This file is private to alice. Nobody else has a key for it.\n"),
    ("board_report_FAKE.pdf", "application/pdf",
     fake_pdf(["FAKE TEST DATA - CS3002 demo document", "Board report (invented)",
               "This PDF is private to alice."])),
]


def unlock_keys(user: User, password: str) -> tuple[bytes, bytes]:
    """Do what a login does: password -> KEK -> private keys."""
    kek = crypto.derive_kek(password, user.kek_salt)
    return crypto.unwrap_private_keys(user.wrapped_private_keys, kek)


def seed(app, verbose: bool = True) -> dict:
    """Create users and documents inside `app`. Returns their ids (used by
    the demo scripts)."""
    say = print if verbose else (lambda *args, **kwargs: None)
    with app.app_context():
        users: dict[str, User] = {}
        for username, role in USERS:
            user, recovery_key = create_user(username, TEST_PASSWORD, role)
            log_event(user.id, "REGISTER", ip="seed", details="created by seed.py")
            users[username] = user
            say(f"  user {username:<6} role={role:<5} recovery key: {recovery_key}")

        alice = users["alice"]
        x_private, ed_private = unlock_keys(alice, TEST_PASSWORD)
        doc_ids = []
        for filename, mime, content in SAMPLE_DOCS:
            doc = storage.create_document(alice, ed_private, filename, mime, content)
            log_event(alice.id, "UPLOAD", doc.id, ip="seed", details=f"size={doc.size}")
            doc_ids.append(doc.id)
            say(f"  document {filename:<24} id={doc.id}")

        # Share the FIRST document with bob as a viewer.
        shared = db.session.get(storage.Document, doc_ids[0])
        dek = storage.get_dek(shared, alice.id, x_private)
        storage.share_document(shared, dek, users["bob"], "viewer", alice, None)
        log_event(alice.id, "SHARE", shared.id, ip="seed",
                  details=f"to=user#{users['bob'].id}; role=viewer; expiry=never")
        say(f"  shared {SAMPLE_DOCS[0][0]} with bob (viewer)")

        return {"shared_doc": doc_ids[0], "private_doc": doc_ids[1], "pdf_doc": doc_ids[2],
                "users": {name: user.id for name, user in users.items()}}


def reset(app) -> None:
    """Delete every table and every encrypted blob."""
    with app.app_context():
        db.drop_all()
        db.create_all()
        install_append_only_triggers()
        for blob in Path(app.config["STORAGE_DIR"]).glob("*.bin"):
            blob.unlink()


def main() -> int:
    app = create_app()
    with app.app_context():
        has_data = db.session.query(User).count() > 0
    if "--reset" in sys.argv:
        print("Resetting database and storage/ ...")
        reset(app)
    elif has_data:
        print("The database already has users. Run  python seed.py --reset  to start again.")
        return 1

    print("Seeding FAKE test data:")
    seed(app)
    print(f"\nDone. Every account uses the password  {TEST_PASSWORD}")
    print("Start the app with:  python run.py   then open http://127.0.0.1:5000")
    return 0


if __name__ == "__main__":
    sys.exit(main())
