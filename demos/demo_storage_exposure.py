"""
Attack demo #3 - Storage exposure                [Member A: Crypto & Storage]

The attacker steals a full copy of storage/ and of the database file
(stolen laptop, leaked backup, malicious hosting admin). They have NO
password and NOT the .env file.
Expected: only ciphertext, wrapped keys and Argon2id hashes.

Run:  python demos/demo_storage_exposure.py
"""
import os
import shutil
import sqlite3

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from common import PASSWORD, Demo
import seed as seed_module

demo = Demo(3, "storage_exposure", "Storage exposure (stolen disk and database)",
            threat="Attacker copies storage/ and the database file, then reads them offline",
            asset="Document contents, file names, passwords and keys at rest")

demo.section("ATTACK: copy everything that is on disk")
loot = demo.folder / "stolen"
shutil.copytree(demo.storage_dir, loot / "storage")
shutil.copy(demo.db_path, loot / "app.db")
demo.info("copied storage/ and app.db into the attacker's folder")

demo.step("1. what is inside storage/ ?")
blobs = sorted((loot / "storage").glob("*.bin"))
for blob in blobs:
    data = blob.read_bytes()
    demo.info(f"{blob.name}  {len(data):>5} bytes  starts: {data[:24].hex()}")

demo.step("2. search every stolen byte for known plaintext")
everything = b"".join(b.read_bytes() for b in blobs) + (loot / "app.db").read_bytes()
needles = {
    "document text 'FAKE TEST DATA'": b"FAKE TEST DATA",
    "document text 'Person A, 100000'": b"Person A, 100000",
    "PDF header '%PDF-1.4'": b"%PDF-1.4",
    "file name 'salary_sheet_FAKE.txt'": b"salary_sheet",
    "file name 'board_report_FAKE.pdf'": b"board_report",
    f"the password '{PASSWORD}'": PASSWORD.encode(),
}
found = {}
for label, needle in needles.items():
    found[label] = needle in everything
    demo.info(f"{'FOUND    ' if found[label] else 'not found'}  {label}")

connection = sqlite3.connect(loot / "app.db")
demo.step("3. table users - what the attacker learns about accounts")
for username, role, password_hash, wrapped in connection.execute(
        "SELECT username, role, password_hash, wrapped_private_keys FROM users"):
    demo.info(f"{username:<6} {role:<5} hash={password_hash[:44]}...")
    demo.info(f"{'':<12} wrapped private keys={wrapped[:20].hex()}... ({len(wrapped)} bytes)")

demo.step("4. table documents - metadata")
documents = connection.execute(
    "SELECT id, owner_id, enc_filename, size, mime, sha256, created_at FROM documents").fetchall()
for doc_id, owner, enc_name, size, mime, digest, created in documents:
    demo.info(f"id={doc_id[:8]}.. owner=user#{owner} size={size} mime={mime}")
    demo.info(f"{'':<4}created={created[:19]} sha256={digest[:16]}.. "
              f"enc_filename={enc_name[:16].hex()}..")

demo.step("5. table wrapped_keys - the document keys")
for doc_id, user_id, wrapped in connection.execute(
        "SELECT doc_id, user_id, wrapped_dek FROM wrapped_keys"):
    demo.info(f"doc={doc_id[:8]}.. user#{user_id} wrapped_dek={wrapped[:24].hex()}.. "
              f"({len(wrapped)} bytes)")
connection.close()

demo.step("6. try to decrypt a stolen blob with 1000 random AES-256 keys")
target = blobs[0].read_bytes()
successes = 0
for _ in range(1000):
    try:
        AESGCM(os.urandom(32)).decrypt(target[:12], target[12:], None)
        successes += 1
    except Exception:
        pass
demo.info(f"successful decryptions: {successes} of 1000 (the key space is 2^256)")

demo.section("AFTER: expected vs actual")
demo.check("no document content, file name or password appears in the stolen data",
           not any(found.values()))
demo.check("blobs contain exactly nonce + ciphertext + tag (size = plaintext + 28 bytes)",
           sorted(len(b.read_bytes()) for b in blobs)
           == sorted(len(content) + 28 for _, _, content in seed_module.SAMPLE_DOCS))
demo.check("passwords are stored only as Argon2id hashes",
           all(h.startswith("$argon2id$") for (h,) in sqlite3.connect(loot / "app.db")
               .execute("SELECT password_hash FROM users")))
demo.check("random keys decrypt nothing", successes == 0)

demo.section("What still LEAKS (known metadata leakage)")
for line in (
    "- how many documents exist, their sizes (ciphertext size = plaintext size + 28)",
    "- upload / change timestamps and the MIME type of each document",
    "- usernames, roles, and which user owns which document",
    "- who a document is shared with (ACL and wrapped_keys rows)",
    "- the SHA-256 of each plaintext: it does not reveal the content, but an",
    "  attacker who already has a candidate file can confirm that it is the same",
    "- the audit log (who did what, when, from which IP address)",
):
    print(f"  {line}")

demo.finish("""
Confidentiality at rest depends on the users' passwords: the attacker can run
an offline guessing attack against the Argon2id hashes / wrapped private keys.
Argon2id (64 MiB, t=3) makes each guess expensive, but a weak password still
falls. Metadata listed above is not encrypted. A server that is compromised
WHILE users are logged in can read their keys from memory; this demo covers
data at rest only.
""")
