# Design Decision Records

Six design decision records (DDRs). Each states the problem, the alternatives
considered, the decision with its justification, the information-security
concepts involved, and the limitations accepted.

## DDR-1: Document storage and protection (Member A)

**Problem.** Uploaded documents must stay confidential even if the server's
disk, a backup or the database is copied by an attacker.

**Alternatives considered.**

| Option | Assessment |
|---|---|
| Plaintext files with operating-system permissions | Rejected. Any disk or backup leak exposes everything |
| Full-disk encryption only | Rejected as the only control. It protects a powered-off disk, not a running server |
| Encrypted BLOBs in the database | Rejected. Contents and metadata leak together; the database grows quickly |
| Encrypted files on disk, metadata in the database | **Chosen** |

**Decision.** Each document is encrypted in memory before it touches the
disk. `storage/` contains only `nonce | ciphertext | tag` under random UUID
names. The database holds the metadata, with the file name encrypted.

**Justification.** A leak of one store reveals no content. Random blob names
remove path traversal and prevent matching files to URLs. Atomic writes
prevent half-written files. Deleting the wrapped keys makes old backups of a
deleted document unreadable.

**Security concepts.** Confidentiality at rest, defence in depth, separation
of data and metadata, crypto-shredding, metadata leakage.

**Limitations and trade-offs.** Sizes, timestamps, MIME types, ownership and
the sharing graph remain visible. In-memory encryption limits uploads to
10 MB. Evidence: attack demo #3.

## DDR-2: Cryptographic design and key management (Member A)

**Problem.** Decide which keys exist, who can use them, and how they survive
password changes, sharing and compromise, without giving the administrator a
key to every document.

**Alternatives considered.**

| Option | Assessment |
|---|---|
| One server master key | Rejected. Single point of failure; administrator can read everything |
| Client-side end-to-end encryption in the browser | Rejected for this project. Strongest against a malicious server, but the cryptographic code would live in JavaScript that the same server delivers, and is harder to test and defend |
| Files encrypted directly with a password-derived key | Rejected. Sharing would mean sharing the password |
| Envelope encryption with per-user key pairs | **Chosen** |

**Decision.** AES-256-GCM with a random DEK per document. The DEK is wrapped
to each authorised user's X25519 public key (ephemeral ECDH, HKDF-SHA256,
AES-256-GCM). Private keys are stored encrypted under a KEK derived from the
user's password with Argon2id (64 MiB, 3 iterations), using a salt separate
from the login hash. Unwrapped private keys exist only in server memory for
the life of a session. A one-time recovery key protects a second wrapped copy.

**Justification.** Only audited library primitives are used. Authenticated
encryption gives integrity with confidentiality. A leaked DEK exposes one
document. A password change re-wraps two keys instead of re-encrypting files.
The administrator holds no key that opens user documents.

**Security concepts.** Authenticated encryption, hybrid encryption, key
hierarchy, key lifecycle, key separation, memory-hard key derivation, trust
boundaries.

**Limitations and trade-offs.** The running server is trusted and holds keys
in memory. Losing both the password and the recovery key loses the documents.
Protection at rest is bounded by password strength. Memory wiping in Python
is best effort.

## DDR-3: Authentication and access-control model (Member B)

**Problem.** Identify users reliably and decide, for every request, whether
this user may perform this action on this document.

**Alternatives considered.**

| Option | Assessment |
|---|---|
| Pure RBAC | Rejected. Cannot express per-document sharing |
| Pure DAC | Rejected. No place for administrator duties |
| ABAC | Rejected. A policy engine is more than the scope needs and is harder to verify |
| RBAC for system roles plus a per-document ACL | **Chosen** |

**Decision.** Argon2id password hashing with lockout, rate limiting and
optional TOTP. System roles `admin` and `user`; document roles `owner`,
`editor` and `viewer`. A single `@authorize(action)` decorator on every
document route performs the ACL lookup on the server and denies by default.
"No access" returns 404; "insufficient role" returns 403. The administrator
role grants no document permission.

**Justification.** One enforcement point is easy to review and test. Denying
by default means a missing rule fails safely. Returning 404 prevents probing
for valid document ids. UUID ids reduce guessing but are not relied on.

**Security concepts.** Least privilege, complete mediation, fail-safe
defaults, separation of duties, insecure direct object reference (IDOR),
session management, multi-factor authentication.

**Limitations and trade-offs.** Lockout allows deliberate locking of a known
account. A new route without the decorator would be unprotected (covered by
tests). Evidence: attack demos #1, #2 and #5.

## DDR-4: Sharing and revocation (Member B)

**Problem.** Let an owner grant and withdraw access for individual users,
with the withdrawal taking effect at once.

**Alternatives considered.**

| Option | Assessment |
|---|---|
| Public links | Rejected. Possession of the link is the only control |
| ACL entry only | Rejected. Access would rest on application logic alone |
| DEK re-wrap plus ACL entry, optional DEK rotation, signed links behind login | **Chosen** |

**Decision.** Sharing wraps the DEK to the recipient's public key and adds an
ACL row with a role and optional expiry. Revoking deletes both. A hard revoke
also rotates the DEK and re-encrypts the file. Share links are signed tokens
that expire after 15 minutes and still require login and an ACL row.

**Justification.** Access needs both a permission and a key, so a fault in
one control does not expose the document. Revocation is immediate because the
ACL is consulted on every request. A leaked link is useless to someone who is
not already authorised.

**Security concepts.** Revocation, key rotation, capability versus identity
based access, token integrity (HMAC), time-limited credentials.

**Limitations and trade-offs.** Downloaded copies cannot be recalled. A soft
revoke does not protect against a DEK saved earlier. Hard revoke costs one
re-encryption. Evidence: attack demo #6.

## DDR-5: Audit logging (Member C)

**Problem.** Record security events so that misuse can be investigated, and
make changes to the record detectable.

**Alternatives considered.**

| Option | Assessment |
|---|---|
| Plain table or text file | Rejected. Silent edits are possible |
| Plain hash chain | Rejected. An attacker can recompute the chain |
| External log service or write-once storage | Best in production; outside the scope of a self-contained project |
| Append-only table with HMAC hash chain and verification | **Chosen** |

**Decision.** Every security event becomes a row with
`entry_hash = HMAC-SHA256(AUDIT_KEY, prev_hash + canonical JSON of the entry)`.
Triggers reject updates and deletes. `verify_chain()` and the admin
**Verify audit integrity** button report the first broken row. Secrets and
contents are never logged.

**Justification.** An edit changes a row's HMAC; a deletion or reordering
breaks the link to the previous row. The HMAC key is kept outside the
database, so database access alone is not enough to forge the chain.

**Security concepts.** Accountability, integrity, tamper evidence versus
tamper proofing, message authentication codes, separation of secrets.

**Limitations and trade-offs.** With the database and `AUDIT_KEY` together
the chain can be rebuilt. Truncating the newest rows is not detected by the
chain alone. Both are mitigated by exporting the chain head hash off the
server. The log gives accountability rather than non-repudiation. Evidence:
attack demo #7.

## DDR-6: Integrity verification (Member A)

**Problem.** Detect any change to a stored document and identify who produced
the current content.

**Alternatives considered.**

| Option | Assessment |
|---|---|
| Stored hash only | Rejected. An attacker who changes the file can change the hash |
| HMAC with a server key | Detects changes, but proves nothing about which user wrote the content |
| Digital signature only | Proves authorship; verification happens after decryption |
| AES-GCM tag plus SHA-256 plus Ed25519 signature | **Chosen** |

**Decision.** Three checks run on every view and download: the AES-GCM tag
(the encrypted file is unmodified and belongs to this document id), the
SHA-256 of the plaintext against the recorded hash, and the uploader's
Ed25519 signature over that hash. If any check fails, the page shows
**TAMPERED**, no content is returned, and `INTEGRITY_FAIL` is logged.

**Justification.** The GCM tag stops modified ciphertext before any plaintext
is released. The signature adds authenticity: a viewer who knows the DEK
cannot forge the owner's signature.

**Security concepts.** Integrity versus authenticity, digital signatures,
authenticated encryption, fail closed.

**Limitations and trade-offs.** Tampering is detected, not repaired; recovery
needs backups. The signer's identity is a database field, so an attacker with
database write access and their own account could substitute a document
signed by themselves. The server holds signing keys during a session, so a
signature shows the account, not the person. Evidence: attack demo #4.
