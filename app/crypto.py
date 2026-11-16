"""
app/crypto.py  --  [Member A: Crypto & Storage]

Every cryptographic operation of the system lives in this one file so that it
can be reviewed (and defended in the viva) in one place.

RULE: we never implement a primitive ourselves. Everything below is a thin
wrapper around two audited libraries:
  * pyca/cryptography  -> AES-256-GCM, X25519, Ed25519, HKDF, SHA-256
  * argon2-cffi        -> Argon2id

Design: ENVELOPE ENCRYPTION with per-user key pairs.

    password --Argon2id--> KEK --AES-GCM--> user's private keys   (at rest in DB)
    random DEK --AES-GCM--> document                              (storage/*.bin)
    DEK --X25519 + HKDF + AES-GCM--> one wrapped copy per authorised user

So a stolen disk + database contains only ciphertext, wrapped keys and
password hashes. Nothing is readable without a user's password.
"""
from __future__ import annotations

import base64
import hashlib
import os
import secrets
from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# --------------------------------------------------------------------------
# Parameters (all in one place so they are easy to justify)
# --------------------------------------------------------------------------
KEY_LEN = 32      # 256-bit keys: AES-256, and the size of X25519/Ed25519 keys
NONCE_LEN = 12    # 96 bits: the nonce size AES-GCM is designed for (NIST SP 800-38D)
TAG_LEN = 16      # 128-bit GCM authentication tag (appended by the library)
SALT_LEN = 16     # 128-bit random salt for Argon2id

# Argon2id cost. OWASP's minimum is m=19 MiB, t=2, p=1; we use a stronger
# setting (m=64 MiB, t=3, p=2) because a login happens rarely and each guess
# an attacker makes must also pay 64 MiB of RAM, which defeats GPU cracking.
ARGON2_TIME_COST = 3
ARGON2_MEMORY_KIB = 64 * 1024
ARGON2_PARALLELISM = 2

# Domain-separation labels. Using a different label for each purpose means a
# ciphertext created for one purpose can never be accepted for another.
AAD_PRIVATE_KEYS = b"sdms/v1/private-keys"
AAD_FILENAME = b"sdms/v1/filename"
INFO_DEK_WRAP = b"sdms/v1/dek-wrap"


class CryptoError(Exception):
    """Decryption/authentication failed: wrong key OR the data was modified.

    We deliberately raise ONE generic error for every failure. Telling an
    attacker *why* decryption failed can turn the system into an oracle.
    """


# --------------------------------------------------------------------------
# Small internal AES-256-GCM helpers
# --------------------------------------------------------------------------
def _aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Return nonce | ciphertext | tag.

    Why AES-GCM: it is AUTHENTICATED encryption. One operation gives
    confidentiality and integrity, so a modified ciphertext is rejected
    instead of being decrypted into garbage (unlike AES-CBC/CTR alone).

    Why a fresh random nonce every time: reusing a nonce with the same key
    breaks GCM completely. 96 random bits are safe for far more messages than
    any single key in this system will ever encrypt.
    """
    nonce = os.urandom(NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def _aead_decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    """Reverse of _aead_encrypt. Raises CryptoError if anything was changed."""
    if len(blob) < NONCE_LEN + TAG_LEN:
        raise CryptoError("ciphertext is too short")
    nonce, ciphertext = blob[:NONCE_LEN], blob[NONCE_LEN:]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:  # wrong key, wrong AAD, or tampered bytes
        raise CryptoError("authentication failed") from exc


# --------------------------------------------------------------------------
# User key pairs
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class UserKeys:
    """Raw 32-byte keys of one user."""
    x25519_private: bytes    # decrypts DEKs wrapped for this user (SECRET)
    x25519_public: bytes     # others wrap DEKs to this
    ed25519_private: bytes   # signs document hashes (SECRET)
    ed25519_public: bytes    # others verify the signature with this


def generate_user_keys() -> UserKeys:
    """Create the two key pairs every user gets at registration.

    Two SEPARATE pairs because one key should have one purpose:
      * X25519  -> key agreement (encryption of DEKs)
      * Ed25519 -> digital signatures (integrity + authenticity of documents)
    Both are modern elliptic-curve algorithms (~128-bit security) with small
    32-byte keys and no risky parameters to choose (unlike RSA padding modes).
    """
    x_priv = X25519PrivateKey.generate()
    ed_priv = Ed25519PrivateKey.generate()
    return UserKeys(
        x25519_private=x_priv.private_bytes_raw(),
        x25519_public=x_priv.public_key().public_bytes_raw(),
        ed25519_private=ed_priv.private_bytes_raw(),
        ed25519_public=ed_priv.public_key().public_bytes_raw(),
    )


# --------------------------------------------------------------------------
# Password -> KEK, and protecting the private keys at rest
# --------------------------------------------------------------------------
def new_salt() -> bytes:
    """Random salt so equal passwords still give different keys/hashes."""
    return os.urandom(SALT_LEN)


def derive_kek(password: str, salt: bytes) -> bytes:
    """Derive the 256-bit Key-Encryption-Key (KEK) from the user's password.

    Argon2id is MEMORY-HARD, so an attacker who steals the database cannot
    cheaply brute-force passwords on GPUs/ASICs.

    The salt used here is DIFFERENT from the salt inside the login hash. If
    both used the same salt, the stored login hash would effectively be the
    KEK, and a database thief could decrypt the private keys directly.
    """
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_KIB,
        parallelism=ARGON2_PARALLELISM,
        hash_len=KEY_LEN,
        type=Type.ID,
    )


def wrap_private_keys(x25519_private: bytes, ed25519_private: bytes, kek: bytes) -> bytes:
    """Encrypt both private keys under the KEK for storage in the database.

    The server therefore stores private keys only in encrypted form; without
    the user's password (-> KEK) they are useless, even to the admin.
    """
    return _aead_encrypt(kek, x25519_private + ed25519_private, AAD_PRIVATE_KEYS)


def unwrap_private_keys(blob: bytes, kek: bytes) -> tuple[bytes, bytes]:
    """Decrypt the private keys at login. Wrong password -> CryptoError."""
    raw = _aead_decrypt(kek, blob, AAD_PRIVATE_KEYS)
    if len(raw) != 2 * KEY_LEN:
        raise CryptoError("unexpected private key length")
    return raw[:KEY_LEN], raw[KEY_LEN:]


def generate_recovery_key() -> str:
    """One-time recovery key shown ONCE at registration (160 random bits).

    Because the KEK comes from the password, a forgotten password would mean
    all of the user's documents are lost forever. A second copy of the
    private keys is therefore wrapped under this recovery key. The server
    never stores the recovery key itself.
    """
    text = base64.b32encode(secrets.token_bytes(20)).decode("ascii")
    return "-".join(text[i:i + 4] for i in range(0, len(text), 4))


def normalise_recovery_key(text: str) -> str:
    """Accept the key with or without dashes/spaces and in any letter case."""
    return "".join(ch for ch in text.upper() if ch.isalnum())


# --------------------------------------------------------------------------
# Login password hashing (used by Member B's auth code)
# --------------------------------------------------------------------------
_password_hasher = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_KIB,
    parallelism=ARGON2_PARALLELISM,
)


def hash_password(password: str) -> str:
    """Argon2id hash for login. The output string embeds its own random salt
    and parameters, so parameters can be raised later without a schema change."""
    return _password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Constant-time verification of a login password. Never raises."""
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


# --------------------------------------------------------------------------
# Document encryption (the "envelope")
# --------------------------------------------------------------------------
def generate_dek() -> bytes:
    """Random 256-bit Data-Encryption-Key from the OS CSPRNG."""
    return os.urandom(KEY_LEN)


def encrypt_document(plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    """Encrypt a document under a brand-new random DEK.

    Returns (blob, dek) where blob = nonce | ciphertext | tag.

    One DEK PER DOCUMENT limits the damage of a leaked key to one file and
    makes sharing possible: we share a document by sharing its DEK, not the
    user's password or master key.

    `aad` (we pass the document id) is authenticated but not encrypted. It
    binds the blob to its database row, so an attacker with disk access cannot
    swap two encrypted files without detection.
    """
    dek = generate_dek()
    return _aead_encrypt(dek, plaintext, aad), dek


def encrypt_with_dek(dek: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt new content under an EXISTING DEK (used when an editor uploads
    a new version). A fresh nonce is generated, so reusing the DEK is safe."""
    return _aead_encrypt(dek, plaintext, aad)


def decrypt_document(blob: bytes, dek: bytes, aad: bytes = b"") -> bytes:
    """Decrypt a document blob. Raises CryptoError if even one bit of the
    nonce, ciphertext, tag or aad was modified (this is the tamper check)."""
    return _aead_decrypt(dek, blob, aad)


def encrypt_filename(filename: str, dek: bytes) -> bytes:
    """Filenames are sensitive ("salary_2026.pdf" already tells a story), so
    they are encrypted with the document's DEK and a filename-specific label."""
    return _aead_encrypt(dek, filename.encode("utf-8"), AAD_FILENAME)


def decrypt_filename(blob: bytes, dek: bytes) -> str:
    return _aead_decrypt(dek, blob, AAD_FILENAME).decode("utf-8")


# --------------------------------------------------------------------------
# Wrapping the DEK for a user (ECIES-style hybrid encryption)
# --------------------------------------------------------------------------
def _wrap_key(shared_secret: bytes, ephemeral_pub: bytes, recipient_pub: bytes) -> bytes:
    """HKDF turns the raw ECDH output into a uniform AES key. Both public
    keys go into the salt so the key is bound to this exact exchange."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=ephemeral_pub + recipient_pub,
        info=INFO_DEK_WRAP,
    ).derive(shared_secret)


def wrap_dek(dek: bytes, recipient_x25519_public: bytes) -> bytes:
    """Encrypt a DEK so that ONLY the owner of the matching private key can
    recover it. Returns ephemeral_public(32) | nonce(12) | ciphertext+tag.

    Steps (standard ECIES construction):
      1. make a one-time (ephemeral) X25519 key pair
      2. ECDH(ephemeral private, recipient public) -> shared secret
      3. HKDF-SHA256(shared secret) -> wrapping key
      4. AES-256-GCM(wrapping key, DEK)

    Only the recipient's PUBLIC key is needed, so the server can share a
    document with a user who is not logged in. The ephemeral private key is
    thrown away, so nobody (not even the sender) can unwrap this copy later.
    """
    ephemeral = X25519PrivateKey.generate()
    ephemeral_pub = ephemeral.public_key().public_bytes_raw()
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(recipient_x25519_public))
    key = _wrap_key(shared, ephemeral_pub, recipient_x25519_public)
    return ephemeral_pub + _aead_encrypt(key, dek, INFO_DEK_WRAP)


def unwrap_dek(wrapped: bytes, recipient_x25519_private: bytes) -> bytes:
    """Recover a DEK with the recipient's private key. Raises CryptoError if
    the wrapped key was made for someone else or was modified."""
    if len(wrapped) < KEY_LEN + NONCE_LEN + TAG_LEN:
        raise CryptoError("wrapped key is too short")
    ephemeral_pub, body = wrapped[:KEY_LEN], wrapped[KEY_LEN:]
    private = X25519PrivateKey.from_private_bytes(recipient_x25519_private)
    try:
        shared = private.exchange(X25519PublicKey.from_public_bytes(ephemeral_pub))
    except ValueError as exc:  # e.g. an all-zero (invalid) public key
        raise CryptoError("invalid ephemeral key") from exc
    key = _wrap_key(shared, ephemeral_pub, private.public_key().public_bytes_raw())
    return _aead_decrypt(key, body, INFO_DEK_WRAP)


# --------------------------------------------------------------------------
# Integrity and authenticity: SHA-256 + Ed25519 signature
# --------------------------------------------------------------------------
def sha256(data: bytes) -> bytes:
    """SHA-256 digest of the PLAINTEXT document (collision resistant)."""
    return hashlib.sha256(data).digest()


def sign(digest: bytes, ed25519_private: bytes) -> bytes:
    """Sign a document hash with the uploader's private signing key.

    The GCM tag already proves "not modified by someone without the DEK".
    The signature adds AUTHENTICITY: it proves WHICH user produced this
    content. A user who only has the DEK (e.g. a viewer) cannot forge the
    owner's signature, and the server cannot forge it without the user's
    password-protected private key.
    """
    return Ed25519PrivateKey.from_private_bytes(ed25519_private).sign(digest)


def verify(digest: bytes, signature: bytes, ed25519_public: bytes) -> bool:
    """True only if `signature` over `digest` was made by the matching key."""
    try:
        Ed25519PublicKey.from_public_bytes(ed25519_public).verify(signature, digest)
        return True
    except (InvalidSignature, ValueError):
        return False
