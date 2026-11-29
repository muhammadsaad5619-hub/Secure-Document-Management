# Research and Design

Part 1 presents the research for the five security areas. Each area lists the
alternatives that were considered, the approach selected, the reasons, and the
limitations. Parts 2 to 4 give the resulting database, cryptographic and
access-control designs.

# Part 1: Research

## 1. Secure storage (Member A)

**Question.** How should documents be stored so that a person who obtains the
server's disk or database cannot read them?

| Alternative | Advantage | Problem |
|---|---|---|
| Plaintext files on disk, protected by operating-system permissions | Simple and fast | Any disk theft, backup leak or path-traversal bug exposes every document |
| Full-disk encryption only (BitLocker, LUKS) | Transparent to the application | Protects a powered-off disk only. While the server runs, every file is readable by anyone who reaches the file system |
| Files stored as BLOBs inside the database | One place to back up | Database grows quickly; a single SQL injection or database leak exposes contents and metadata together |
| One application-wide key encrypting every file | Easy key handling | One leaked key exposes every document of every user; the administrator can read everything |
| **Per-document encryption, ciphertext on the file system, metadata in the database** | A leak of either store alone reveals no content; damage of one leaked key is one document | More key management |

**Selected approach.** Each document is encrypted in server memory with its
own random 256-bit key (the DEK) using AES-256-GCM, and only
`nonce | ciphertext | tag` is written to `storage/<uuid>.bin`. The database
stores metadata: owner, encrypted file name, size, MIME type, SHA-256 of the
plaintext, signature, wrapped keys and the ACL.

**Reasons.**
- Confidentiality at rest does not depend on file permissions or on the
  operator.
- Contents and metadata are separated, so one leak does not expose both.
- Blob names are random UUIDs that differ from the document id, so a directory
  listing cannot be matched to URLs. User-supplied file names never become
  paths, which removes path traversal.
- File names are encrypted because names alone can be sensitive.
- Deleting a document deletes every wrapped DEK, which makes any remaining
  backup copy of the blob unreadable (crypto-shredding).

**Limitations.**
- Metadata is not hidden: number of documents, sizes, timestamps, MIME types,
  the owner-to-document mapping and the sharing graph.
- The plaintext SHA-256 lets an attacker confirm a guess about a document's
  exact content.
- Files are encrypted in memory, so the upload size is limited to 10 MB.
- The server sees plaintext during upload and download (see area 2).

## 2. Cryptography and key management (Member A)

**Question.** Which algorithms protect the documents, where do the keys come
from, where are they stored, and what happens when a key or password is lost
or compromised?

| Alternative | Advantage | Problem |
|---|---|---|
| A single server master key in a configuration file | Simple; password reset is easy | Anyone with the server (including the administrator) reads everything; one secret to steal |
| Client-side end-to-end encryption in the browser (WebCrypto) | The server never sees plaintext or keys | Much more code in JavaScript, where it is hard to test and to defend; key handling in the browser; the server still delivers the JavaScript, so it must still be trusted |
| Password-derived key encrypting files directly | No stored keys | Sharing would require sharing the password; password change would require re-encrypting every file |
| **Envelope encryption with per-user key pairs** | Sharing by key wrapping; password change re-wraps two keys only; stolen storage is unreadable; administrator has no key | The server handles keys in memory while the user is logged in |

**Selected approach.**

| Purpose | Algorithm | Parameters |
|---|---|---|
| Document and file-name encryption | AES-256-GCM | 256-bit random DEK per document, 96-bit random nonce, 128-bit tag |
| Wrapping the DEK for a user | X25519 ECDH + HKDF-SHA256 + AES-256-GCM (ECIES construction) | Fresh ephemeral key pair per wrap |
| Password to key-encryption key | Argon2id | 64 MiB memory, 3 iterations, parallelism 2, 16-byte salt |
| Login password hash | Argon2id | Same cost, separate random salt |
| Integrity and authorship | SHA-256 + Ed25519 signature | Signed by the uploader |
| Audit chain | HMAC-SHA256 | Key from `.env` |

All primitives come from the `cryptography` (pyca) and `argon2-cffi`
libraries. No primitive is implemented in project code.

**Reasons.**
- AES-GCM is authenticated encryption: confidentiality and integrity in one
  operation, so modified ciphertext is rejected rather than decrypted.
- X25519 and Ed25519 give about 128-bit security with 32-byte keys and have
  no padding modes or parameters to misconfigure, unlike RSA.
- Separate key pairs for encryption and signing keep one key to one purpose.
- Argon2id is memory-hard, which makes offline guessing on GPUs expensive.
- Two different salts are used for the login hash and the KEK, so the stored
  hash cannot be used as the encryption key.

**Key lifecycle.** See Part 3.

**Limitations.**
- The server is trusted while it runs: it holds unwrapped private keys for
  logged-in users and sees plaintext during requests.
- Security at rest is bounded by password strength.
- A lost password and a lost recovery key together mean permanent loss of
  that user's documents. This is the intended cost of the administrator not
  having a master key.
- There is no forward secrecy for stored documents: a DEK that leaks decrypts
  that document until the key is rotated.

## 3. Authentication and authorisation (Member B)

**Question.** How are users identified, and how does the system decide what
each user may do with each document?

| Alternative (authentication) | Problem |
|---|---|
| Fast hashes (MD5, SHA-256) with salt | Billions of guesses per second on GPUs |
| bcrypt or PBKDF2 | Acceptable, but not memory-hard; Argon2id is the current OWASP first choice |
| **Argon2id + lockout + rate limit + optional TOTP** | Selected |

| Alternative (authorisation) | Advantage | Problem |
|---|---|---|
| Pure RBAC (roles only) | Simple | Cannot express "this user may read this one document" |
| Pure DAC (ACL only) | Fine-grained | No notion of administrator duties |
| ABAC (attribute rules) | Very flexible | Policy engine is over-engineering for this scope and harder to verify |
| **RBAC for system roles + per-document ACL (DAC)** | Each model used where it fits | Two mechanisms to explain |

**Selected approach.**
- Passwords: Argon2id, minimum length 10, maximum 128.
- Brute force: account lockout for 15 minutes after 5 failures and a per-IP
  rate limit. One generic error message is used for unknown user, wrong
  password and locked account. A dummy hash is verified for unknown users so
  response time does not reveal which usernames exist.
- Sessions: a new session id at each login; cookie flags `HttpOnly`,
  `SameSite=Strict` and (configurable) `Secure`; 15-minute idle timeout; CSRF
  token on every form.
- Second factor: optional TOTP with replay protection.
- System roles: `admin` and `user`. Document roles: `owner`, `editor`,
  `viewer`.
- One decorator, `@authorize(action)`, on every document route. It denies by
  default and runs on the server for every request.

**Reasons.** Least privilege (each role has the smallest set of actions),
complete mediation (every request is checked, nothing is cached), fail-safe
defaults (no ACL row means no access), and separation of duties (the
administrator role carries no document permission).

**Limitations.**
- Lockout can be abused to lock a known username on purpose.
- The TOTP secret is stored unencrypted in the database.
- A route added without the decorator would be unprotected; tests request
  every document route as an unauthorised user to catch this.
- The in-memory key store and rate limiter assume a single server process.

## 4. Secure sharing and revocation (Member B)

**Question.** How can an owner give another user access without giving away
their own secrets, and how is access taken back?

| Alternative | Advantage | Problem |
|---|---|---|
| Public "anyone with the link" URLs | Convenient | The link is the only secret; it leaks through history, logs and forwarding |
| ACL entry only | Simple | Access is enforced only by application logic; a logic bug or a database edit grants access to plaintext-capable keys |
| Share the owner's key or password | None | Destroys accountability; cannot be revoked |
| **Re-wrap the DEK to the recipient's public key + ACL entry** | Access is enforced by cryptography and by the ACL; revocable per user | Requires the owner to be logged in to share |

**Selected approach.**
- Share: the owner's session unwraps the DEK and wraps it to the recipient's
  X25519 public key. An ACL row records role, grantor and optional expiry.
- Revoke: the ACL row and the wrapped DEK are deleted. The effect is
  immediate because the ACL is read on every request.
- Hard revoke: additionally a new DEK is generated, the file is re-encrypted
  and the new DEK is wrapped for the remaining users.
- Expiry: an expired ACL row is treated as absent and is removed with its
  wrapped key.
- Share links: HMAC-signed tokens (itsdangerous) valid for 15 minutes. A link
  only points to a document. The visitor must still log in and must still be
  on the ACL.

**Limitations.**
- Revocation cannot recall copies that were downloaded while access was valid.
- A soft revoke leaves the file under the old DEK. A user who saved the DEK
  and later obtains the blob could decrypt it; hard revoke closes this gap.
- Share links are valid for their full 15 minutes and are not single-use;
  their safety comes from the login and ACL requirement.
- Owners can see whether a username exists when sharing.

## 5. Auditing and accountability (Member A)

**Question.** Which events are recorded, and how can the system show that the
record has not been changed afterwards?

| Alternative | Advantage | Problem |
|---|---|---|
| Plain database table | Easy to query | Anyone with database access can edit or delete rows without trace |
| Plain text log file | Simple | Same problem; harder to filter |
| Plain SHA-256 hash chain | Detects careless edits | An attacker who edits a row can recompute all later hashes |
| External log service or SIEM, write-once storage | Strongest: the log leaves the attacked machine | Needs extra infrastructure beyond the project scope |
| **Append-only table with an HMAC hash chain and a verify function** | Tamper-evident with a key that is not in the database; self-contained | Not tamper-proof; depends on the secrecy of `AUDIT_KEY` |

**Selected approach.**
- Events: registration, login success and failure, lockout, logout, recovery,
  password and TOTP changes, upload, view, download, edit, delete, share,
  revoke, link creation and use, permission denied, integrity failure and
  administrator actions.
- Fields: timestamp (UTC), user id, IP address, action, document id, result,
  details, `prev_hash`, `entry_hash`.
- `entry_hash = HMAC-SHA256(AUDIT_KEY, prev_hash + canonical_json(entry))`.
- Database triggers reject `UPDATE` and `DELETE` on the table.
- `verify_chain()` recomputes every link and returns the first broken row.
- Passwords, keys, tokens and file contents are never passed to the log.
- The administrator sees the log and account metadata, not documents. A
  suspicious-activity view highlights five or more failed logins, or three or
  more denied requests, by one actor within ten minutes.

**Limitations.**
- An attacker holding both the database and `AUDIT_KEY` can forge a valid
  chain.
- Removing only the newest rows leaves a valid shorter chain. Exporting the
  chain head hash to another system detects both cases.
- The log provides accountability. Strict non-repudiation would need each
  entry to be signed by the acting user's key.
- The audit log is itself sensitive metadata and is not encrypted.

# Part 2: Database and storage design

## Tables

| Table | Important columns | Notes |
|---|---|---|
| `users` | `username`, `password_hash`, `role`, `failed_attempts`, `locked_until`, `disabled`, `totp_secret`, `totp_enabled`, `totp_last_step`, `x25519_public`, `ed25519_public`, `wrapped_private_keys`, `kek_salt`, `recovery_wrapped_keys`, `recovery_salt` | Private keys appear only in wrapped form |
| `documents` | `id` (UUID), `owner_id`, `blob_name` (UUID), `enc_filename`, `size`, `mime`, `sha256`, `signature`, `signed_by`, `created_at`, `updated_at` | No plaintext content or name |
| `document_acl` | `doc_id`, `user_id`, `role`, `granted_by`, `expires_at` | Unique per (document, user) |
| `wrapped_keys` | `doc_id`, `user_id`, `wrapped_dek` | One row per user who can decrypt |
| `audit_log` | `timestamp`, `user_id`, `action`, `doc_id`, `result`, `ip`, `details`, `prev_hash`, `entry_hash` | Append-only (triggers) |

## What is stored where

| Data | Location | Form |
|---|---|---|
| Document content | `storage/<blob_name>.bin` | AES-256-GCM ciphertext: 12-byte nonce, ciphertext, 16-byte tag |
| File name | `documents.enc_filename` | AES-256-GCM under the DEK |
| DEK | `wrapped_keys.wrapped_dek` | ECIES: ephemeral public key (32), nonce (12), ciphertext and tag (48) |
| User private keys | `users.wrapped_private_keys` | AES-256-GCM under the password KEK |
| Password | `users.password_hash` | Argon2id encoded hash |
| Unwrapped private keys | Server memory only | Wiped at logout, timeout and restart |
| `SECRET_KEY`, `AUDIT_KEY` | `.env` | Not in the database or repository |

All database access goes through the SQLAlchemy ORM, which sends values as
bound parameters. SQLite was chosen so that the examiner can run the project
without installing a database server; the models work unchanged on PostgreSQL.

# Part 3: Cryptographic design

## Key hierarchy

```
password ──Argon2id(kek_salt)──► KEK ──AES-256-GCM──► X25519 + Ed25519 private keys
recovery key ──Argon2id(recovery_salt)──► recovery KEK ──AES-256-GCM──► second copy

random DEK ──AES-256-GCM(aad = document id)──► document blob
random DEK ──AES-256-GCM──► file name
DEK ──X25519 ECDH + HKDF-SHA256 + AES-256-GCM──► one wrapped copy per authorised user

SHA-256(plaintext) ──Ed25519(uploader private key)──► signature
```

## Key lifecycle

| Stage | What happens |
|---|---|
| Generation | Key pairs at registration; DEK at upload. All from the operating system's secure random generator through the library |
| Storage | Private keys wrapped under the KEK; DEKs wrapped per user; nothing unwrapped on disk |
| Use | Private keys are unwrapped at login into server memory; a DEK is unwrapped only for the duration of a request |
| Distribution | Sharing wraps the DEK to the recipient's public key. No secret is sent between users |
| Password change | The same private keys are re-wrapped under a KEK from the new password with a new salt. Documents are untouched. Other sessions are ended |
| Recovery | The recovery key unwraps the second copy; the keys are re-wrapped under the new password and a new recovery key is issued |
| Rotation | Hard revoke or "Rotate key" creates a new DEK, re-encrypts the file and re-wraps for the remaining users |
| Revocation | The user's wrapped DEK and ACL row are deleted |
| Destruction | Deleting a document deletes all wrapped DEKs and the blob. Logout and timeout overwrite the in-memory private keys |

## Trust assumptions

- The running server process is trusted. It handles plaintext and unwrapped
  keys in memory.
- Data at rest is not trusted to stay private: disk, database and backups may
  leak.
- The administrator is trusted to manage accounts and not trusted with
  document contents.
- The two cryptographic libraries and the operating system's random number
  generator are trusted.
- Users are trusted to protect their passwords and recovery keys.

# Part 4: Access-control design

## Roles

| Level | Role | Meaning |
|---|---|---|
| System (RBAC) | `user` | May upload documents and act on documents according to the ACL |
| System (RBAC) | `admin` | May list, lock and unlock accounts, read the audit log and verify it. Has no document permission from this role |
| Document (DAC) | `owner` | The uploader. Exactly one per document |
| Document (DAC) | `editor` | Granted by the owner |
| Document (DAC) | `viewer` | Granted by the owner |

## Permission matrix

| Action | Route | Owner | Editor | Viewer | No ACL row (including admin) |
|---|---|---|---|---|---|
| read (view, download) | `GET /documents/<id>`, `/download` | Yes | Yes | Yes | 404 |
| edit (new version) | `POST /documents/<id>/edit` | Yes | Yes | 403 | 404 |
| share, create link | `POST /documents/<id>/share`, `/link` | Yes | 403 | 403 | 404 |
| revoke, rotate key | `POST /documents/<id>/revoke`, `/rotate` | Yes | 403 | 403 | 404 |
| delete | `POST /documents/<id>/delete` | Yes | 403 | 403 | 404 |
| admin panel | `/admin/...` | by system role: `admin` only; others 403 |  |  |  |

## Where checks happen

1. **Session guard** (`app/__init__.py`, before every request): the session
   must still have live keys on the server; idle, locked or restarted
   sessions are ended.
2. **`@authorize(action)`** (`app/authz.py`, on every route with a document
   id): loads the document and the caller's ACL row, removes expired rows,
   and compares the role with the permission matrix. Failures are logged as
   `PERMISSION_DENIED`.
3. **`@admin_required`** on every admin route.
4. **Cryptographic enforcement** (`app/storage.py`): without a wrapped DEK
   for the user, decryption is impossible even if a check were bypassed.
5. **CSRF protection** on every state-changing request.

The user interface hides controls a role cannot use, but this is only for
convenience. Attack demo #5 sends the hidden requests directly and shows that
the server refuses them.
