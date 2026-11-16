"""
app/storage.py  --  [Member A: Crypto & Storage]

Document operations: everything that touches the storage/ folder or a DEK.

What is stored where
--------------------
  storage/<uuid>.bin : nonce | ciphertext | GCM tag      (nothing else)
  database           : owner, ENCRYPTED filename, size, mime, SHA-256 of the
                       plaintext, Ed25519 signature, wrapped DEKs, ACL

Plaintext exists only in server memory while a request is handled. It is
never written to disk, not even as a temporary file.

These functions do NOT check permissions. Routes must pass through
@authorize (app/authz.py) before calling them.
"""
from __future__ import annotations

import hmac
import os
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from flask import current_app

from . import crypto
from .extensions import db
from .models import Document, DocumentACL, User, WrappedKey, utcnow


# --------------------------------------------------------------------------
# Encrypted blobs on disk
# --------------------------------------------------------------------------
def _blob_path(blob_name: str) -> Path:
    """Path of a blob. The name must parse as a UUID, so a value such as
    '../../app.db' can never be used to escape storage/ (path traversal)."""
    safe_name = str(uuid.UUID(blob_name))
    return Path(current_app.config["STORAGE_DIR"]) / f"{safe_name}.bin"


def write_blob(blob_name: str, data: bytes) -> None:
    """Write atomically: a crash can never leave a half-written document."""
    path = _blob_path(blob_name)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_bytes(data)          # `data` is already ciphertext
    os.replace(temp, path)


def read_blob(blob_name: str) -> bytes | None:
    try:
        return _blob_path(blob_name).read_bytes()
    except FileNotFoundError:
        return None


def delete_blob(blob_name: str) -> None:
    _blob_path(blob_name).unlink(missing_ok=True)


# --------------------------------------------------------------------------
# Create / open
# --------------------------------------------------------------------------
def create_document(owner: User, owner_ed25519_private: bytes, filename: str,
                    mime: str, plaintext: bytes) -> Document:
    """Encrypt and store a new upload.

    1. fresh DEK, AES-256-GCM, document id bound as associated data
    2. SHA-256 of the plaintext, signed with the uploader's Ed25519 key
    3. DEK wrapped for the owner's public key (only the owner can open it)
    4. owner ACL row
    """
    doc_id = str(uuid.uuid4())
    blob_name = str(uuid.uuid4())

    blob, dek = crypto.encrypt_document(plaintext, aad=doc_id.encode())
    digest = crypto.sha256(plaintext)

    write_blob(blob_name, blob)
    doc = Document(
        id=doc_id, owner_id=owner.id, blob_name=blob_name,
        enc_filename=crypto.encrypt_filename(filename, dek),
        size=len(plaintext), mime=mime,
        sha256=digest.hex(),
        signature=crypto.sign(digest, bytes(owner_ed25519_private)),
        signed_by=owner.id,
    )
    db.session.add(doc)
    db.session.add(DocumentACL(doc_id=doc_id, user_id=owner.id, role="owner",
                               granted_by=owner.id))
    db.session.add(WrappedKey(doc_id=doc_id, user_id=owner.id,
                              wrapped_dek=crypto.wrap_dek(dek, owner.x25519_public)))
    db.session.commit()
    return doc


def get_dek(doc: Document, user_id: int, x25519_private: bytes) -> bytes | None:
    """Unwrap this user's copy of the DEK. None if they have no copy (or it
    was damaged), which makes the document unreadable for them."""
    row = db.session.query(WrappedKey).filter_by(doc_id=doc.id, user_id=user_id).first()
    if row is None:
        return None
    try:
        return crypto.unwrap_dek(row.wrapped_dek, bytes(x25519_private))
    except crypto.CryptoError:
        return None


def get_filename(doc: Document, dek: bytes | None) -> str:
    """Decrypt the filename; a safe placeholder if it cannot be decrypted."""
    if dek is None:
        return "(unavailable)"
    try:
        return crypto.decrypt_filename(doc.enc_filename, dek)
    except (crypto.CryptoError, UnicodeDecodeError):
        return "(filename damaged)"


@dataclass
class OpenResult:
    ok: bool                       # True  -> "Integrity verified"
    plaintext: bytes | None        # None whenever ok is False
    reason: str = ""               # which check failed -> shown as "TAMPERED"


def open_document(doc: Document, dek: bytes | None) -> OpenResult:
    """Decrypt a document and run ALL integrity checks.

    Three independent layers, in order:
      1. AES-GCM tag   - the encrypted file on disk was not modified
      2. SHA-256       - the plaintext matches the hash recorded at upload
      3. Ed25519       - that hash was signed by the user recorded as signer

    If any check fails we return NO plaintext at all: tampered content is
    never shown to the user.
    """
    if dek is None:
        return OpenResult(False, None, "the document key could not be unwrapped")
    blob = read_blob(doc.blob_name)
    if blob is None:
        return OpenResult(False, None, "the encrypted file is missing from storage")
    try:
        plaintext = crypto.decrypt_document(blob, dek, aad=doc.id.encode())
    except crypto.CryptoError:
        return OpenResult(False, None, "AES-GCM authentication failed (file modified on disk)")

    digest = crypto.sha256(plaintext)
    if not hmac.compare_digest(digest.hex(), doc.sha256):
        return OpenResult(False, None, "SHA-256 hash does not match the recorded hash")
    if doc.signer is None or not crypto.verify(digest, doc.signature, doc.signer.ed25519_public):
        return OpenResult(False, None, "Ed25519 signature is not valid for the recorded signer")
    return OpenResult(True, plaintext)


# --------------------------------------------------------------------------
# Edit (new version by an owner or editor)
# --------------------------------------------------------------------------
def replace_content(doc: Document, dek: bytes, editor: User,
                    editor_ed25519_private: bytes, plaintext: bytes) -> None:
    """Store a new version under the same DEK (fresh nonce), signed by the
    user who made the change, so the signature always names the last author."""
    new_blob_name = str(uuid.uuid4())
    write_blob(new_blob_name, crypto.encrypt_with_dek(dek, plaintext, aad=doc.id.encode()))
    old_blob_name = doc.blob_name

    digest = crypto.sha256(plaintext)
    doc.blob_name = new_blob_name
    doc.size = len(plaintext)
    doc.sha256 = digest.hex()
    doc.signature = crypto.sign(digest, bytes(editor_ed25519_private))
    doc.signed_by = editor.id
    doc.updated_at = utcnow()
    db.session.commit()
    delete_blob(old_blob_name)      # only after the database points at the new file


# --------------------------------------------------------------------------
# Sharing and revocation
# --------------------------------------------------------------------------
def share_document(doc: Document, dek: bytes, recipient: User, role: str,
                   granted_by: User, expires_at: datetime | None) -> None:
    """Give `recipient` access: wrap the DEK to THEIR public key + ACL row.

    The owner's password/private key is never shared; the recipient gets
    their own encrypted copy of this one document's key. Sharing again
    updates the role/expiry.
    """
    acl = db.session.query(DocumentACL).filter_by(doc_id=doc.id, user_id=recipient.id).first()
    if acl is None:
        acl = DocumentACL(doc_id=doc.id, user_id=recipient.id, granted_by=granted_by.id,
                          role=role)
        db.session.add(acl)
    acl.role, acl.expires_at, acl.granted_by = role, expires_at, granted_by.id

    db.session.query(WrappedKey).filter_by(doc_id=doc.id, user_id=recipient.id).delete()
    db.session.add(WrappedKey(doc_id=doc.id, user_id=recipient.id,
                              wrapped_dek=crypto.wrap_dek(dek, recipient.x25519_public)))
    db.session.commit()


def revoke_access(doc: Document, user_id: int) -> bool:
    """Soft revoke: delete the ACL row AND the user's wrapped DEK.
    Returns False if the user had no access. The owner cannot be revoked."""
    if user_id == doc.owner_id:
        return False
    removed = db.session.query(DocumentACL).filter_by(doc_id=doc.id, user_id=user_id).delete()
    db.session.query(WrappedKey).filter_by(doc_id=doc.id, user_id=user_id).delete()
    db.session.commit()
    return removed > 0


def hard_revoke(doc: Document, old_dek: bytes) -> int:
    """Rotate the DEK: new key, re-encrypt, re-wrap for the REMAINING users.

    Why: a soft revoke deletes the user's wrapped key, but a malicious user
    may have saved the raw DEK while they had access. After rotation that old
    DEK decrypts nothing that is stored on the server any more.

    It cannot recall a copy of the file the user already downloaded
    (limitation stated in the report). Returns the number of re-wrapped keys.
    """
    result = open_document(doc, old_dek)
    if not result.ok:
        raise crypto.CryptoError("cannot rotate the key of a document that fails integrity checks")

    new_dek = crypto.generate_dek()
    filename = get_filename(doc, old_dek)
    new_blob_name = str(uuid.uuid4())
    write_blob(new_blob_name,
               crypto.encrypt_with_dek(new_dek, result.plaintext, aad=doc.id.encode()))
    old_blob_name = doc.blob_name

    doc.blob_name = new_blob_name
    doc.enc_filename = crypto.encrypt_filename(filename, new_dek)
    doc.updated_at = utcnow()
    # The plaintext did not change, so sha256 + signature stay valid.

    db.session.query(WrappedKey).filter_by(doc_id=doc.id).delete()
    remaining = db.session.query(DocumentACL).filter_by(doc_id=doc.id).all()
    for acl in remaining:
        db.session.add(WrappedKey(doc_id=doc.id, user_id=acl.user_id,
                                  wrapped_dek=crypto.wrap_dek(new_dek, acl.user.x25519_public)))
    db.session.commit()
    delete_blob(old_blob_name)
    return len(remaining)


def delete_document(doc: Document) -> None:
    """Remove the blob, every wrapped key and every ACL row.
    With all wrapped DEKs gone, even a backup copy of the blob is unreadable
    (this is called crypto-shredding)."""
    blob_name = doc.blob_name
    db.session.query(WrappedKey).filter_by(doc_id=doc.id).delete()
    db.session.query(DocumentACL).filter_by(doc_id=doc.id).delete()
    db.session.delete(doc)
    db.session.commit()
    delete_blob(blob_name)
