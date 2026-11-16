# System Architecture

The Secure Document Management System is a single Flask web application. It
has three security layers, each owned by one team member, placed between the
browser and the two places where data rests (the database and the storage
folder).

## Components

| Component | File(s) | Owner | Responsibility |
|---|---|---|---|
| Browser | Jinja2 templates, Bootstrap 5 | Member C | Displays pages. Holds only a signed session cookie. It is not trusted. |
| Route handlers | `app/routes/*.py` | A, B, C | Receive requests, call the layers below, and render pages. |
| Session guard | `app/__init__.py` | Member C | Before every request: is the session still live (idle timeout, lock)? |
| Authorisation | `app/authz.py` | Member B | `@authorize(action)`: ACL lookup, deny by default, logs denials. |
| Key store | `app/keystore.py` | Member B | Unwrapped private keys in server memory, keyed by session id. |
| Cryptography | `app/crypto.py` | Member A | Every cryptographic operation (AES-GCM, X25519, Ed25519, Argon2id). |
| Storage service | `app/storage.py` | Member A | Encrypt, store, open, verify, share, revoke and delete documents. |
| Audit log | `app/audit.py` | Member C | HMAC hash-chained, append-only event log and its verification. |
| Database | SQLite, `app/models.py` | Member B | Metadata, ACL, wrapped keys, password hashes, audit rows. |
| Blob storage | `storage/<uuid>.bin` | Member A | Encrypted documents only: `nonce | ciphertext | tag`. |
| Secrets | `.env` | Member C | `SECRET_KEY` (cookies, CSRF, links) and `AUDIT_KEY` (audit HMAC). |

## Component and data-flow diagram

![Components and data flows](architecture.png)

The same diagram as Mermaid source (renders on GitHub):

```mermaid
flowchart LR
    subgraph Client["Untrusted: user's browser"]
        B[Browser<br/>session cookie only]
    end

    subgraph Server["Trusted while running: Flask process"]
        R[Routes<br/>auth / documents / sharing / admin]
        G[Session guard<br/>idle timeout, lock]
        Z[authz.py<br/>authorize: ACL check]
        K[(keystore.py<br/>private keys in RAM)]
        C[crypto.py<br/>AES-GCM, X25519,<br/>Ed25519, Argon2id]
        S[storage.py<br/>encrypt / verify]
        A[audit.py<br/>HMAC hash chain]
    end

    subgraph AtRest["Untrusted at rest: disk"]
        DB[(SQLite database<br/>metadata, ACL,<br/>wrapped keys, hashes,<br/>audit_log)]
        FS[(storage/<br/>uuid.bin =<br/>nonce + ciphertext + tag)]
        ENV[.env<br/>SECRET_KEY, AUDIT_KEY]
    end

    B -- "HTTPS request + cookie + CSRF token" --> R
    R --> G --> Z
    Z -- "ACL row?" --> DB
    Z -- "allowed" --> S
    Z -- "denied: PERMISSION_DENIED" --> A
    S -- "private key for this session" --> K
    S -- "wrap / unwrap, encrypt / decrypt, sign / verify" --> C
    S -- "wrapped DEK, metadata" --> DB
    S -- "ciphertext only" --> FS
    R -- "every security event" --> A
    A -- "append row (prev_hash, entry_hash)" --> DB
    ENV -. "AUDIT_KEY" .-> A
    ENV -. "SECRET_KEY" .-> R
    R -- "page or decrypted download (no-store)" --> B
```

## Data flows

### Registration
1. The browser sends a username and password.
2. `crypto.generate_user_keys()` creates an X25519 key pair (encryption) and
   an Ed25519 key pair (signing).
3. The password goes through Argon2id twice with two different salts: once to
   produce the login hash, once to derive the key-encryption key (KEK).
4. The private keys are encrypted with AES-256-GCM under the KEK. A second
   copy is encrypted under a key derived from a random recovery key.
5. The database stores the hash, the public keys, both wrapped copies and the
   salts. The recovery key is shown once and is not stored.

### Login
1. Rate limit and lockout checks run first.
2. The password is verified against the Argon2id hash.
3. The KEK is derived and the private keys are unwrapped.
4. The keys are placed in the in-memory key store under a new random session
   id. Only that id goes into the signed cookie.
5. If TOTP is enabled, the keys stay in a pending entry until the code is
   verified.

### Upload
1. `@login_required` and the session guard run.
2. The file is read into memory. A random 256-bit DEK is generated.
3. The file is encrypted with AES-256-GCM (the document id is bound as
   associated data) and written to `storage/<uuid>.bin`.
4. SHA-256 of the plaintext is signed with the uploader's Ed25519 key.
5. The DEK is wrapped to the owner's X25519 public key.
6. The database receives the metadata, the wrapped DEK and an owner ACL row.
   `UPLOAD` is written to the audit log.

### Download
1. `@authorize("read")` loads the ACL row for (user, document). No row, or an
   expired row, ends the request with 404 and a `PERMISSION_DENIED` entry.
2. The user's wrapped DEK is unwrapped with the private key from the key store.
3. The blob is decrypted. AES-GCM rejects any modified byte.
4. SHA-256 is recomputed and compared; the Ed25519 signature is verified.
5. Only if all three checks pass is the plaintext sent, with
   `Cache-Control: no-store`. Otherwise the page shows **TAMPERED** and
   `INTEGRITY_FAIL` is logged.

### Share and revoke
1. `@authorize("share")`: only the owner passes.
2. The owner's session unwraps the DEK and wraps it again to the recipient's
   public key. An ACL row (role, optional expiry) is added.
3. Revoke deletes the ACL row and the recipient's wrapped DEK. A hard revoke
   also generates a new DEK, re-encrypts the file and re-wraps the new DEK
   for the remaining users.

### Audit
Every route calls `log_event()`. Each row stores `prev_hash` and
`entry_hash = HMAC-SHA256(AUDIT_KEY, prev_hash + canonical_json(entry))`.
The admin's **Verify audit integrity** button recomputes the chain and
reports the first broken row.

## Trust boundaries

1. **Browser to server.** All input is untrusted. Controls: server-side
   validation, CSRF tokens, session cookie flags, the authorisation decorator,
   rate limiting, output escaping and a Content-Security-Policy.
2. **Server process to disk.** The disk is treated as readable by an
   attacker. Controls: only ciphertext, wrapped keys and hashes are written.
3. **Application to administrator.** The admin role is trusted to manage
   accounts, not to read documents. Controls: no admin document route and no
   wrapped DEK for the admin.
4. **Running server.** The Flask process is trusted while it runs: it sees
   plaintext and unwrapped keys in memory during a request. This is the main
   trust assumption of the design (see DDR-2).
