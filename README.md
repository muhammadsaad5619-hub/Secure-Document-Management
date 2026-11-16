# Secure Document Management System

CS3002 Information Security semester project. A small web application that
encrypts every document, checks per-document permissions on the server for
every request, detects tampering, and keeps a tamper-evident audit log.

All accounts and documents created by `seed.py` are fake test data.

## Features

- Encrypted storage: each document has its own AES-256-GCM key. Only
  ciphertext is written to `storage/`. File names are encrypted too.
- Per-user key pairs (X25519 for encryption, Ed25519 for signing). Private
  keys are stored encrypted under a key derived from the user's password and
  are held unwrapped only in server memory during a session.
- Integrity check on every view and download: AES-GCM tag, SHA-256 and the
  uploader's Ed25519 signature. The page shows **Integrity verified** or
  **TAMPERED**.
- Accounts: Argon2id password hashing, lockout after 5 failures, rate
  limiting, optional TOTP two-factor login, one-time recovery key, 15-minute
  idle timeout, CSRF protection on every form.
- Access control: system roles (admin, user) and per-document roles (owner,
  editor, viewer), enforced by one `@authorize` decorator on every document
  route. The admin cannot read documents.
- Sharing with a role and optional expiry, revocation, hard revoke (key
  rotation), and signed 15-minute share links that still need login.
- Audit log with an HMAC-SHA256 hash chain, append-only triggers, an admin
  viewer with filters, a **Verify audit integrity** button, and
  suspicious-activity highlighting.

## Security design summary

```
password ──Argon2id──► KEK ──AES-256-GCM──► user's private keys   (database)
random DEK ──AES-256-GCM──► document                              (storage/<uuid>.bin)
DEK ──X25519 + HKDF + AES-256-GCM──► one wrapped copy per authorised user
SHA-256(document) ──Ed25519──► signature by the uploader
audit row: entry_hash = HMAC-SHA256(AUDIT_KEY, prev_hash + entry)
```

A stolen disk or database contains only ciphertext, wrapped keys and Argon2id
hashes. Details: [docs/design.md](docs/design.md),
[docs/architecture.md](docs/architecture.md),
[docs/threat_model.md](docs/threat_model.md), [docs/ddr.md](docs/ddr.md).

## Setup

Requires Python 3.10 or newer (developed on 3.11) and git.

### Windows (PowerShell)

```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
python -c "import secrets; print('SECRET_KEY=' + secrets.token_hex(32)); print('AUDIT_KEY=' + secrets.token_hex(32))"
```

Paste the two printed lines into `.env`, replacing the placeholder lines. Then:

```powershell
python seed.py
python run.py
```

### Linux / macOS

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python -c "import secrets; print('SECRET_KEY=' + secrets.token_hex(32)); print('AUDIT_KEY=' + secrets.token_hex(32))"
```

Paste the two printed lines into `.env`, replacing the placeholder lines. Then:

```bash
python seed.py
python run.py
```

Open <http://127.0.0.1:5000>. The app refuses to start while `.env` still
holds the placeholder values.

To start again with clean data: `python seed.py --reset`.

**Windows note.** If a package fails to import with "An Application Control
policy has blocked this file", Windows Smart App Control is blocking a newly
released native library. `requirements.txt` already pins `SQLAlchemy` and
`argon2-cffi-bindings` to releases that load; keep those pins.

## Test accounts

Created by `seed.py`. Every account uses the password `Test@12345`.

| Username | Role | Access |
|---|---|---|
| `alice` | user | Owns three documents |
| `bob` | user | Viewer of `project_plan_FAKE.txt` only |
| `carol` | user | No access to any document |
| `admin` | admin | Users and audit log; no documents |

`seed.py` prints a recovery key for each account. A restart of the server
signs everyone out, because private keys are kept in memory only.

## Tests

```
python -m pytest -v
```

81 tests: cryptography (`tests/test_crypto.py`), storage and integrity
(`tests/test_documents.py`), access control and authentication
(`tests/test_access_control.py`), audit chain (`tests/test_audit.py`). The
tests use a temporary database and never touch `app.db` or `storage/`.

## Attack demos

Each demo builds a temporary seeded copy of the app, attacks it, prints
before and after, and saves the output to `docs/evidence/`.

```
python demos/run_all.py
```

| # | Script | Scenario | Owner |
|---|---|---|---|
| 1 | `demos/demo_unauthorized_access.py` | carol requests alice's document | Member B |
| 2 | `demos/demo_id_manipulation.py` | bob swaps the document id | Member B |
| 3 | `demos/demo_storage_exposure.py` | attacker reads `storage/` and the database | Member A |
| 4 | `demos/demo_tamper.py` | a byte is flipped in a stored file | Member A |
| 5 | `demos/demo_privilege_misuse.py` | viewer sends owner requests; user opens `/admin` | Member B |
| 6 | `demos/demo_revocation.py` | bob retries after being revoked | Member B |
| 7 | `demos/demo_audit_tamper.py` | an audit row is edited, then deleted | Member C |

Manual steps for demo 2 with Burp Suite or browser DevTools:
[docs/burp_steps.md](docs/burp_steps.md).

## Report

```
python docs/make_diagram.py     # redraw docs/architecture.png
python make_report.py           # build "<roll numbers> IS Project.docx"
```

Edit the `MEMBERS` list at the top of `make_report.py` first.

## Project layout

```
app/
  __init__.py        app factory, session guard, security headers   [Member C]
  config.py          settings, secrets from .env                    [Member C]
  crypto.py          all cryptographic operations                   [Member A]
  storage.py         encrypted blobs, verify, share, revoke, rotate [Member A]
  models.py          database tables                                [Member B]
  keystore.py        private keys in server memory                  [Member B]
  authz.py           permission matrix, @authorize                  [Member B]
  audit.py           HMAC hash chain, verify_chain                  [Member C]
  routes/auth.py       register, login, 2FA, recovery               [Member B]
  routes/documents.py  upload, view, download, edit, delete         [Member A]
  routes/sharing.py    share, revoke, rotate, share links           [Member B]
  routes/admin.py      users, audit viewer, verify                  [Member C]
  templates/, static/  Bootstrap 5 pages (served locally)           [Member C]
storage/             encrypted blobs only (git-ignored)
tests/               pytest suite
demos/               seven attack demos
docs/                design, DDRs, threat model, test report, evidence
seed.py              fake users and documents
run.py               starts the server on 127.0.0.1:5000
make_report.py       builds the Word report
```

## Team split

| Member | Layer | Demos | Design decision records |
|---|---|---|---|
| Member A | Cryptography and storage | 3, 4 | DDR-1, DDR-2, DDR-6 |
| Member B | Authentication and access control | 1, 2, 5, 6 | DDR-3, DDR-4 |
| Member C | Audit, UI, integration and documentation | 7 | DDR-5 |

## Known limitations

- The running server is trusted: it sees plaintext and unwrapped keys in
  memory during a session.
- Metadata is not encrypted (sizes, timestamps, owners, sharing graph).
- Losing both the password and the recovery key loses the documents.
- Downloaded copies cannot be recalled after revocation.
- Tampering is detected, not repaired; keep backups.
- The audit chain can be forged by someone holding both the database and
  `AUDIT_KEY`; export the chain head off the server.
- The in-memory key store and rate limiter assume one server process.
- Run behind HTTPS with `SESSION_COOKIE_SECURE=1` outside local demos.

## Acknowledgements

Libraries, standards and the use of AI assistance are listed in
[docs/references.md](docs/references.md).
