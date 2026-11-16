"""
Attack demo #4 - Document modification           [Member A: Crypto & Storage]

An attacker with write access to storage/ flips bytes inside an encrypted
file, hoping the owner will download corrupted or manipulated content.
Expected: decryption fails, the app shows TAMPERED, serves nothing, and logs
INTEGRITY_FAIL.

Run:  python demos/demo_tamper.py
"""
import hashlib

from common import Browser, Demo
from app.extensions import db
from app.models import Document

demo = Demo(4, "tamper", "Document modification on disk",
            threat="Attacker with file-system access changes bytes of a stored document",
            asset="Integrity of alice's document 'salary_sheet_FAKE.txt'")
doc_id = demo.ids["private_doc"]
url = f"/documents/{doc_id}"
with demo.app.app_context():
    blob_path = demo.storage_dir / f"{db.session.get(Document, doc_id).blob_name}.bin"
alice = Browser(demo.app, "alice")

demo.section("BEFORE: untouched file")
original = blob_path.read_bytes()
demo.info(f"file   : storage/{blob_path.name} ({len(original)} bytes)")
demo.info(f"sha256 : {hashlib.sha256(original).hexdigest()}")
page = alice.get(url)
download = alice.get(url + "/download")
demo.http(alice, "GET", url + "/download", download)
demo.check("page shows 'Integrity verified'", b"Integrity verified" in page.data)
demo.check("download succeeds (HTTP 200)", download.status_code == 200)
good_content = download.data

demo.section("ATTACK: flip ONE bit in the middle of the encrypted file")
tampered = bytearray(original)
position = len(tampered) // 2
tampered[position] ^= 0x01
blob_path.write_bytes(bytes(tampered))
demo.info(f"byte {position}: 0x{original[position]:02x} -> 0x{tampered[position]:02x}")
demo.info(f"sha256 : {hashlib.sha256(bytes(tampered)).hexdigest()}")
marker = demo.last_audit_id()

demo.step("alice opens the document page")
page = alice.get(url)
demo.http(alice, "GET", url, page)
demo.step("alice tries to download it")
download = alice.get(url + "/download")
demo.http(alice, "GET", url + "/download", download)

demo.section("AFTER: expected vs actual")
demo.check("page shows 'TAMPERED' and not 'Integrity verified'",
           b"TAMPERED" in page.data and b"Integrity verified" not in page.data)
demo.check("download is refused with HTTP 409", download.status_code == 409)
demo.check("no document content is returned", b"Person A" not in download.data)
failures = demo.audit_since(marker, "INTEGRITY_FAIL")
demo.step("audit log rows written")
demo.show_audit(failures)
demo.check("INTEGRITY_FAIL was logged for this document",
           len(failures) == 2 and failures[0].doc_id == doc_id)

demo.section("RECOVERY: restore the file from a backup copy")
blob_path.write_bytes(original)
download = alice.get(url + "/download")
demo.http(alice, "GET", url + "/download", download)
demo.check("after restoring the backup the document verifies and downloads again",
           download.status_code == 200 and download.data == good_content)

demo.finish("""
The system DETECTS modification but cannot REPAIR it: without a backup the
document is lost (an attacker with write access can always destroy data, so
availability needs backups). Detection covers the encrypted file (AES-GCM
tag) and the recorded hash and signer (SHA-256 + Ed25519). An attacker who
can write to the database AND holds a valid account could replace a whole
document with one signed by their own key; the signer's name shown on the
page would then be theirs, not the owner's.
""")
