# Threat Model

The model follows STRIDE (Spoofing, Tampering, Repudiation, Information
disclosure, Denial of service, Elevation of privilege).

## Assets

| ID | Asset | Security property | Where it lives |
|---|---|---|---|
| A1 | Document contents | Confidentiality, integrity | `storage/*.bin` (encrypted), server memory during a request |
| A2 | Document file names | Confidentiality | Database, encrypted with the DEK |
| A3 | Data-encryption keys (DEK) | Confidentiality | Database, wrapped per user; memory during a request |
| A4 | User private keys | Confidentiality | Database, wrapped under the password KEK; key store in memory |
| A5 | Passwords | Confidentiality | Database, Argon2id hash only |
| A6 | Access-control list | Integrity | Database |
| A7 | Audit log | Integrity, availability | Database, hash-chained |
| A8 | Server secrets (`SECRET_KEY`, `AUDIT_KEY`) | Confidentiality | `.env` file |
| A9 | Sessions | Confidentiality, integrity | Signed cookie plus in-memory key store |

## Attackers considered

| Attacker | Capability | In scope |
|---|---|---|
| Outsider | Sends any HTTP request without an account | Yes |
| Authenticated user | Valid account; tries to reach other users' data or higher privileges | Yes |
| Revoked user | Had access once; kept links, sessions, downloads, possibly a DEK | Yes |
| Storage thief | Reads a copy of the disk and database, without `.env` or passwords | Yes |
| Disk writer | Can modify files in `storage/` or rows in the database | Yes (detection) |
| Curious administrator | Uses the admin panel to try to read documents | Yes |
| Malicious insider with database access | Edits the audit log to hide actions | Yes (detection) |
| Attacker controlling the running server | Reads process memory, changes code | No: stated trust assumption |
| Network attacker | Eavesdrops on traffic | Mitigated by deployment: HTTPS is required in production |

## Trust boundaries

1. Browser to Flask application (all request data is untrusted).
2. Flask process to disk (database and `storage/` are treated as exposed).
3. Normal user to administrator (role boundary).
4. Document owner to other users (per-document boundary).
5. Application to its secrets in `.env`.

## STRIDE analysis

| # | Category | Threat | Asset | Mitigation in this system | Residual risk |
|---|---|---|---|---|---|
| S1 | Spoofing | Password guessing or credential stuffing | A5, A9 | Argon2id hashes; lockout for 15 minutes after 5 failures; per-IP rate limit; optional TOTP; identical error for unknown user, wrong password and locked account | Targeted lockout of a known username (denial of service to that user) |
| S2 | Spoofing | Session hijacking or fixation | A9 | New random session id at every login; `HttpOnly`, `SameSite=Strict`, optional `Secure`; 15-minute idle timeout; session dropped if client IP or browser changes; logout wipes keys | Theft of a live cookie from the user's own machine within the idle window |
| S3 | Spoofing | Cross-site request forgery | A1, A6 | CSRF token on every POST; `SameSite=Strict`; `form-action 'self'` | None known |
| S4 | Spoofing | Replay of an observed TOTP code | A9 | Each 30-second time step is accepted once (`totp_last_step`) | TOTP secret is stored unencrypted in the database |
| T1 | Tampering | Modify an encrypted file on disk | A1 | AES-GCM tag; SHA-256; Ed25519 signature; tampered content is never served | Detection only: recovery needs a backup |
| T2 | Tampering | Swap two encrypted files | A1 | Document id bound as GCM associated data; separate DEK per document | None known |
| T3 | Tampering | Change ACL rows directly in the database | A6 | A forged ACL row does not create a wrapped DEK, so the document still cannot be decrypted | A database writer can delete rows (denial of access) |
| T4 | Tampering | Edit or delete audit rows | A7 | HMAC hash chain; append-only triggers; verification endpoint | Attacker with database and `AUDIT_KEY`; truncation of the newest rows (mitigated by exporting the chain head) |
| T5 | Tampering | SQL injection | A1 to A7 | SQLAlchemy ORM with bound parameters everywhere; no string-built SQL | None known |
| R1 | Repudiation | User denies an action | A7 | Every security event is logged with user, time, IP, document and result | Entries are authenticated by a server key, not signed by the user: accountability, not strict non-repudiation |
| R2 | Repudiation | Uploader denies authorship | A1 | Ed25519 signature over the content hash by the uploader's key | The server holds the unwrapped key during a session, so a compromised server could sign |
| I1 | Information disclosure | Stolen disk, backup or database | A1 to A5 | Envelope encryption; wrapped keys; Argon2id hashes; nothing readable without a password | Metadata leaks (sizes, times, owner mapping, MIME type, plaintext hash); offline guessing of weak passwords |
| I2 | Information disclosure | IDOR: changing the document id | A1 | `@authorize` on every document route; 404 for no access; UUID ids | A future route added without the decorator |
| I3 | Information disclosure | Administrator reads documents | A1 | No admin route to documents; admin holds no wrapped DEK | Admin with server-level access is out of scope |
| I4 | Information disclosure | Cached or sniffed downloads | A1 | `Cache-Control: no-store`; `nosniff`; downloads sent as attachments; HTTPS in production | Files saved by the user are outside the system's control |
| I5 | Information disclosure | Cross-site scripting through file names or previews | A9, A1 | Jinja2 auto-escaping; file names sanitised; strict Content-Security-Policy (no inline script) | None known |
| I6 | Information disclosure | Secrets in logs or repository | A5, A8 | Audit log never receives passwords, keys or content; `.env` is git-ignored; `.env.example` holds placeholders only | Operator error |
| D1 | Denial of service | Large uploads or expensive Argon2 calls | Availability | 10 MB upload limit; rate limits on login, registration, recovery and password change | A distributed attack can still exhaust a single small server |
| D2 | Denial of service | Deleting or corrupting stored files | A1 | Integrity failure is detected and logged | Availability depends on backups, which are outside this project |
| E1 | Elevation of privilege | Viewer performs owner actions by sending requests directly | A1, A6 | Permission matrix checked on the server for every action; 403 and audit entry | None known |
| E2 | Elevation of privilege | Normal user opens the admin panel | A7 | `@admin_required` on every admin route; 403 and audit entry | None known |
| E3 | Elevation of privilege | Revoked user keeps access | A1 | ACL row and wrapped DEK deleted; ACL checked per request; share links still need the ACL; optional DEK rotation | Copies downloaded before revocation |
| E4 | Elevation of privilege | Path traversal through file names | A1 to A8 | Blob names are server-generated UUIDs and are validated as UUIDs; user file names are never used as paths | None known |

## Assumptions

- The server operating system, Python runtime and the two cryptographic
  libraries are not compromised.
- The application is served over HTTPS in production, with
  `SESSION_COOKIE_SECURE=1`.
- The `.env` file is readable only by the application account.
- Users choose passwords that are not trivially guessable. The minimum length
  is enforced; strength beyond that is the user's responsibility.
