"""
tests/test_crypto.py  --  [Member A: Crypto & Storage]

Unit tests for every security function in app/crypto.py:
round-trips, wrong-key failures and tamper detection.
"""
import pytest

from app import crypto


# ---------------------------------------------------------------- key pairs
def test_generate_user_keys_are_random_and_32_bytes():
    a, b = crypto.generate_user_keys(), crypto.generate_user_keys()
    for key in (a.x25519_private, a.x25519_public, a.ed25519_private, a.ed25519_public):
        assert len(key) == 32
    assert a.x25519_private != b.x25519_private
    assert a.ed25519_private != b.ed25519_private


# ---------------------------------------------------------------- KEK
def test_derive_kek_is_deterministic_and_salt_dependent():
    salt = crypto.new_salt()
    kek = crypto.derive_kek("Test@12345", salt)
    assert len(kek) == 32
    assert kek == crypto.derive_kek("Test@12345", salt)          # same inputs
    assert kek != crypto.derive_kek("Test@12345", crypto.new_salt())  # new salt
    assert kek != crypto.derive_kek("Wrong@12345", salt)         # new password


def test_private_keys_wrap_roundtrip():
    keys = crypto.generate_user_keys()
    kek = crypto.derive_kek("Test@12345", crypto.new_salt())
    blob = crypto.wrap_private_keys(keys.x25519_private, keys.ed25519_private, kek)
    assert keys.x25519_private not in blob            # really encrypted
    assert crypto.unwrap_private_keys(blob, kek) == (keys.x25519_private, keys.ed25519_private)


def test_private_keys_unwrap_fails_with_wrong_password():
    keys = crypto.generate_user_keys()
    salt = crypto.new_salt()
    blob = crypto.wrap_private_keys(
        keys.x25519_private, keys.ed25519_private, crypto.derive_kek("Test@12345", salt))
    with pytest.raises(crypto.CryptoError):
        crypto.unwrap_private_keys(blob, crypto.derive_kek("Guess@12345", salt))


def test_recovery_key_format_and_normalisation():
    key = crypto.generate_recovery_key()
    assert key != crypto.generate_recovery_key()
    assert len(crypto.normalise_recovery_key(key)) == 32
    assert crypto.normalise_recovery_key(key.lower().replace("-", " ")) == \
        crypto.normalise_recovery_key(key)


# ---------------------------------------------------------------- passwords
def test_password_hash_and_verify():
    hashed = crypto.hash_password("Test@12345")
    assert hashed.startswith("$argon2id$")
    assert "Test@12345" not in hashed
    assert hashed != crypto.hash_password("Test@12345")   # random salt each time
    assert crypto.verify_password(hashed, "Test@12345") is True
    assert crypto.verify_password(hashed, "test@12345") is False
    assert crypto.verify_password("not-a-hash", "Test@12345") is False


# ---------------------------------------------------------------- documents
def test_document_roundtrip():
    plaintext = b"FAKE TEST DATA - quarterly report" * 100
    blob, dek = crypto.encrypt_document(plaintext, aad=b"doc-1")
    assert len(dek) == 32
    assert plaintext[:20] not in blob
    assert len(blob) == crypto.NONCE_LEN + len(plaintext) + crypto.TAG_LEN
    assert crypto.decrypt_document(blob, dek, aad=b"doc-1") == plaintext


def test_same_plaintext_gives_different_ciphertext():
    blob1, dek1 = crypto.encrypt_document(b"same content")
    blob2, dek2 = crypto.encrypt_document(b"same content")
    assert dek1 != dek2 and blob1 != blob2
    # Same DEK, new version: the nonce must still be fresh.
    v1 = crypto.encrypt_with_dek(dek1, b"same content")
    v2 = crypto.encrypt_with_dek(dek1, b"same content")
    assert v1[:crypto.NONCE_LEN] != v2[:crypto.NONCE_LEN]


def test_decrypt_fails_with_wrong_dek():
    blob, _ = crypto.encrypt_document(b"secret")
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_document(blob, crypto.generate_dek())


@pytest.mark.parametrize("position", [0, 5, 12, 20, -1])
def test_tampering_any_part_of_blob_is_detected(position):
    """Flip one bit in the nonce, the ciphertext or the tag."""
    blob, dek = crypto.encrypt_document(b"A" * 64, aad=b"doc-1")
    tampered = bytearray(blob)
    tampered[position] ^= 0x01
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_document(bytes(tampered), dek, aad=b"doc-1")


def test_blob_cannot_be_moved_to_another_document():
    """The document id is bound as AAD, so swapping blobs is detected."""
    blob, dek = crypto.encrypt_document(b"secret", aad=b"doc-1")
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_document(blob, dek, aad=b"doc-2")


def test_truncated_blob_is_rejected():
    blob, dek = crypto.encrypt_document(b"secret")
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_document(blob[:10], dek)


def test_filename_roundtrip_and_wrong_key():
    dek = crypto.generate_dek()
    blob = crypto.encrypt_filename("salary_2026.pdf", dek)
    assert b"salary" not in blob
    assert crypto.decrypt_filename(blob, dek) == "salary_2026.pdf"
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_filename(blob, crypto.generate_dek())


# ---------------------------------------------------------------- DEK wrapping
def test_wrap_dek_roundtrip():
    alice = crypto.generate_user_keys()
    dek = crypto.generate_dek()
    wrapped = crypto.wrap_dek(dek, alice.x25519_public)
    assert dek not in wrapped
    assert crypto.unwrap_dek(wrapped, alice.x25519_private) == dek


def test_wrap_dek_is_randomised():
    alice = crypto.generate_user_keys()
    dek = crypto.generate_dek()
    assert crypto.wrap_dek(dek, alice.x25519_public) != crypto.wrap_dek(dek, alice.x25519_public)


def test_unwrap_dek_fails_for_other_user():
    alice, carol = crypto.generate_user_keys(), crypto.generate_user_keys()
    wrapped = crypto.wrap_dek(crypto.generate_dek(), alice.x25519_public)
    with pytest.raises(crypto.CryptoError):
        crypto.unwrap_dek(wrapped, carol.x25519_private)


def test_unwrap_dek_detects_tampering():
    alice = crypto.generate_user_keys()
    wrapped = bytearray(crypto.wrap_dek(crypto.generate_dek(), alice.x25519_public))
    wrapped[-1] ^= 0x01
    with pytest.raises(crypto.CryptoError):
        crypto.unwrap_dek(bytes(wrapped), alice.x25519_private)
    with pytest.raises(crypto.CryptoError):
        crypto.unwrap_dek(b"short", alice.x25519_private)


# ---------------------------------------------------------------- signatures
def test_sign_and_verify():
    alice = crypto.generate_user_keys()
    digest = crypto.sha256(b"document content")
    signature = crypto.sign(digest, alice.ed25519_private)
    assert len(signature) == 64
    assert crypto.verify(digest, signature, alice.ed25519_public) is True


def test_verify_rejects_modified_content_and_wrong_signer():
    alice, bob = crypto.generate_user_keys(), crypto.generate_user_keys()
    digest = crypto.sha256(b"document content")
    signature = crypto.sign(digest, alice.ed25519_private)
    assert crypto.verify(crypto.sha256(b"document content!"), signature, alice.ed25519_public) is False
    assert crypto.verify(digest, signature, bob.ed25519_public) is False
    assert crypto.verify(digest, b"\x00" * 64, alice.ed25519_public) is False


def test_sha256_known_value():
    assert crypto.sha256(b"abc").hex() == \
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
