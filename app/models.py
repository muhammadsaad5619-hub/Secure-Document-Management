"""
app/models.py  --  [Member B: Auth & Access Control] (tables)
                   [Member A] Document columns, [Member C] AuditLog

Database design rule: the database holds METADATA and WRAPPED (encrypted)
keys only. It never holds a plaintext document, a plaintext filename, a
password, a private key or a DEK.
"""
from __future__ import annotations

from datetime import datetime, timezone

from flask_login import UserMixin

from .extensions import db


def utcnow() -> datetime:
    """Current UTC time as a naive datetime (SQLite stores no timezone)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(32), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)   # Argon2id string
    role = db.Column(db.String(10), nullable=False, default="user")  # 'admin' | 'user'

    # Brute-force protection
    failed_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)        # automatic lockout
    disabled = db.Column(db.Boolean, nullable=False, default=False)  # admin lock

    # Optional TOTP second factor
    totp_secret = db.Column(db.String(64), nullable=True)
    totp_enabled = db.Column(db.Boolean, nullable=False, default=False)
    totp_last_step = db.Column(db.Integer, nullable=False, default=0)  # blocks code replay

    # Public keys: safe to store in clear, that is what "public" means.
    x25519_public = db.Column(db.LargeBinary, nullable=False)
    ed25519_public = db.Column(db.LargeBinary, nullable=False)

    # Private keys: stored ONLY encrypted (AES-256-GCM under the password KEK).
    wrapped_private_keys = db.Column(db.LargeBinary, nullable=False)
    kek_salt = db.Column(db.LargeBinary, nullable=False)        # NOT the login-hash salt

    # Second encrypted copy of the private keys, under the one-time recovery key.
    recovery_wrapped_keys = db.Column(db.LargeBinary, nullable=False)
    recovery_salt = db.Column(db.LargeBinary, nullable=False)

    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    def is_locked(self) -> bool:
        """True while the automatic lockout is running or an admin disabled the account."""
        if self.disabled:
            return True
        return self.locked_until is not None and self.locked_until > utcnow()


class Document(db.Model):
    __tablename__ = "documents"

    # Random UUID: not guessable. This is NOT the access control (the ACL is);
    # it only avoids leaking how many documents exist.
    id = db.Column(db.String(36), primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)

    # Name of the encrypted file in storage/ (a second random UUID, so the
    # folder listing cannot even be matched to document URLs).
    blob_name = db.Column(db.String(36), nullable=False, unique=True)

    enc_filename = db.Column(db.LargeBinary, nullable=False)    # encrypted with the DEK
    size = db.Column(db.Integer, nullable=False)                # known metadata leak
    mime = db.Column(db.String(100), nullable=False)            # known metadata leak

    # Integrity + authenticity of the current content
    sha256 = db.Column(db.String(64), nullable=False)           # hash of the plaintext
    signature = db.Column(db.LargeBinary, nullable=False)       # Ed25519 over the hash
    signed_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)

    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    owner = db.relationship("User", foreign_keys=[owner_id])
    signer = db.relationship("User", foreign_keys=[signed_by])


class DocumentACL(db.Model):
    """Per-document access control list (discretionary access control)."""
    __tablename__ = "document_acl"
    __table_args__ = (db.UniqueConstraint("doc_id", "user_id", name="uq_acl_doc_user"),)

    id = db.Column(db.Integer, primary_key=True)
    doc_id = db.Column(db.String(36), db.ForeignKey("documents.id"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    role = db.Column(db.String(10), nullable=False)             # owner | editor | viewer
    granted_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    expires_at = db.Column(db.DateTime, nullable=True)          # None = no expiry
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    user = db.relationship("User", foreign_keys=[user_id])
    document = db.relationship("Document", foreign_keys=[doc_id])

    def is_expired(self) -> bool:
        return self.expires_at is not None and self.expires_at <= utcnow()


class WrappedKey(db.Model):
    """The document's DEK, encrypted to ONE user's X25519 public key.

    A user can decrypt a document only if a row exists here for them, so
    access is enforced by cryptography as well as by the ACL check.
    """
    __tablename__ = "wrapped_keys"
    __table_args__ = (db.UniqueConstraint("doc_id", "user_id", name="uq_wk_doc_user"),)

    id = db.Column(db.Integer, primary_key=True)
    doc_id = db.Column(db.String(36), db.ForeignKey("documents.id"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    wrapped_dek = db.Column(db.LargeBinary, nullable=False)


class AuditLog(db.Model):
    """Append-only, hash-chained audit trail (see app/audit.py)."""
    __tablename__ = "audit_log"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    timestamp = db.Column(db.String(32), nullable=False)        # ISO-8601 UTC text
    user_id = db.Column(db.Integer, nullable=True)              # None = not logged in
    action = db.Column(db.String(32), nullable=False, index=True)
    doc_id = db.Column(db.String(36), nullable=True)
    result = db.Column(db.String(10), nullable=False)           # OK | FAIL | DENIED
    ip = db.Column(db.String(45), nullable=True)
    details = db.Column(db.String(255), nullable=False, default="")
    prev_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), nullable=False)
