# Security Testing Report

## Method

Seven attack scenarios were executed against the application. Each scenario
is a script in `demos/` that builds a temporary copy of the application,
seeds it with fictional accounts and documents, performs the attack through
the full HTTP stack (sessions, CSRF tokens, authorisation and audit logging
all active), and compares the actual result with the expected result. The
output of each script is saved in `docs/evidence/`.

All tests were run only against this local application with fictional data.

| Account | Role in the tests |
|---|---|
| `alice` | Owner of three documents |
| `bob` | Viewer of one of alice's documents (`project_plan_FAKE.txt`) |
| `carol` | Normal user with no access to any document |
| `admin` | System administrator |

In addition, 81 automated tests (`pytest`) cover the cryptographic functions,
storage, access control and the audit chain. All 81 pass.

## Summary

| # | Scenario | Owner | Expected | Actual | Result |
|---|---|---|---|---|---|
| 1 | Unauthorized access | Member B | Denied and logged | 404; 2 `PERMISSION_DENIED` rows | Pass |
| 2 | Identifier manipulation | Member B | Denied and logged | 404 on every swapped id; 6 rows | Pass |
| 3 | Storage exposure | Member A | Ciphertext only | No plaintext, names or passwords found | Pass |
| 4 | Document modification | Member A | Detected, not served | TAMPERED; download 409; `INTEGRITY_FAIL` | Pass |
| 5 | Privilege misuse | Member B | Denied and logged | 403 on 11 requests, 404 for admin; 13 rows | Pass |
| 6 | Access after revocation | Member B | All old paths fail | 404 for session, link and new login; old key useless | Pass |
| 7 | Audit tampering | Member A | First broken row reported | Edit flagged at the edited row; delete flagged at the next row | Pass |

## Scenario 1: Unauthorized access

**Threat and asset.** A logged-in user opens a document that was never shared
with them. Asset: confidentiality of `salary_sheet_FAKE.txt`.

**Steps.**
1. alice opens her document (control).
2. carol requests the same page URL.
3. carol requests the download URL directly.
4. A visitor who is not logged in requests the page.

| Check | Expected | Actual |
|---|---|---|
| Owner's request | 200 | 200 |
| carol, page | 404 or 403 | 404 |
| carol, download | 404 or 403 | 404 |
| Document content in the response | None | None |
| Anonymous visitor | Redirect to login | 302 to `/login` |
| Audit log | `PERMISSION_DENIED` entries | 2 rows naming carol and the document |

**Evidence.** `docs/evidence/1_unauthorized_access.txt`.
[Screenshot 1.1: carol's browser showing the 404 page.]
[Screenshot 1.2: admin audit log filtered by `PERMISSION_DENIED`.]

**Limitation and fix.** Protection depends on every document route carrying
the `@authorize` decorator. Fix in place: automated tests request each route
as an unauthorised user. A further improvement would be a test that walks the
URL map and fails if a route with a `doc_id` parameter lacks the decorator.

## Scenario 2: Identifier manipulation

**Threat and asset.** An authorised user changes the document id in a request
to reach other documents (insecure direct object reference). Asset: alice's
private documents.

**Steps.**
1. bob opens the document shared with him (control).
2. In the same session bob replaces the id with the ids of alice's two
   private documents, a random UUID, and a non-UUID value.
3. bob sends a POST delete request with a swapped id.
4. The same attack was repeated by hand following `docs/burp_steps.md`.

| Check | Expected | Actual |
|---|---|---|
| bob's own shared document | 200 | 200 |
| Swapped ids (5 GET requests) | Denied | 404 for all |
| Swapped id in POST delete | Denied | 404 |
| Existing id versus non-existent id | Same response | Both 404 |
| alice's document afterwards | Intact | Present, integrity verified |
| Audit log | Entries for each attempt | 6 `PERMISSION_DENIED` rows for bob |

**Evidence.** `docs/evidence/2_id_manipulation.txt`.
[Screenshot 2.1: Burp Suite request with the swapped id.]
[Screenshot 2.2: the 404 response.]
[Screenshot 2.3: bob listed under Suspicious activity.]

**Limitation and fix.** UUIDs make ids hard to guess but are not access
control, since ids leak through history and links. The control is the
server-side ACL lookup. The project plan anticipated 403; the implementation
returns 404 when the user has no access at all, so that the response does not
confirm that an id exists.

## Scenario 3: Storage exposure

**Threat and asset.** An attacker copies `storage/` and the database file and
analyses them offline, without any password and without `.env`. Assets:
document contents, file names, passwords and keys at rest.

**Steps.**
1. Copy both stores to an attacker folder.
2. List the blobs and print their first bytes.
3. Search every stolen byte for known document text, file names and the
   account password.
4. Dump the `users`, `documents` and `wrapped_keys` tables.
5. Try 1000 random AES-256 keys against one blob.

| Check | Expected | Actual |
|---|---|---|
| Document text in stolen data | Not found | Not found |
| File names in stolen data | Not found | Not found |
| Password in stolen data | Not found | Not found |
| Blob format | Nonce, ciphertext, tag only | Size equals plaintext size plus 28 bytes |
| Password storage | Argon2id hashes | All start with `$argon2id$` |
| Random-key decryption | 0 successes | 0 of 1000 |

**Evidence.** `docs/evidence/3_storage_exposure.txt`.
[Screenshot 3.1: hex view of a `.bin` file.]
[Screenshot 3.2: `sqlite3` query of the `documents` table.]

**Limitation and fix.** Metadata leaks: number and size of documents,
timestamps, MIME types, usernames, ownership, the sharing graph, the
plaintext SHA-256 and the audit log. Confidentiality at rest is bounded by
password strength because the attacker can guess passwords offline against
Argon2id. Possible improvements: pad files to size buckets, replace the
plaintext hash with a keyed hash, and encrypt the database file with a
server-held key.

## Scenario 4: Document modification

**Threat and asset.** An attacker with write access to the file system
changes bytes in a stored document. Asset: integrity of
`salary_sheet_FAKE.txt`.

**Steps.**
1. alice downloads the document (control).
2. One bit in the middle of the `.bin` file is flipped.
3. alice opens the page and then requests the download.
4. The original file is restored from a copy and downloaded again.

| Check | Expected | Actual |
|---|---|---|
| Before tampering | Integrity verified, 200 | Integrity verified, 200 |
| Page after tampering | TAMPERED | TAMPERED; "AES-GCM authentication failed" |
| Download after tampering | Refused | 409, no content returned |
| Audit log | `INTEGRITY_FAIL` | 2 rows for this document |
| After restoring the backup | Verifies again | 200, identical content |

**Evidence.** `docs/evidence/4_tamper.txt`.
[Screenshot 4.1: hex editor showing the changed byte.]
[Screenshot 4.2: document page with the red TAMPERED badge.]

**Limitation and fix.** Tampering is detected but cannot be repaired by the
system; availability depends on backups. The automated tests also cover
swapped blobs, a changed hash in the database, a forged signer and a missing
file. An attacker with database write access and a valid account could
replace a document with one signed by their own key; signing a manifest that
includes the document id and owner would narrow this.

## Scenario 5: Privilege misuse

**Threat and asset.** A user performs actions above their role by sending
requests directly instead of using the interface. Assets: the shared
document, its ACL and the administrator functions.

**Steps.**
1. bob (viewer) sends seven owner or editor requests: delete, share with
   carol, promote himself to editor, revoke the owner, rotate the key, create
   a link, replace the content.
2. carol (normal user) requests three admin pages and sends an admin POST to
   lock alice's account.
3. The administrator requests a user's document page and download.

| Check | Expected | Actual |
|---|---|---|
| Viewer's seven requests | 403 | 403 for all seven |
| Normal user's four admin requests | 403 | 403 for all four |
| Administrator reading a document | Denied | 404 for page and download |
| Document afterwards | Unchanged | Present, verified, original content |
| ACL afterwards | Unchanged | carol has no access; bob is still a viewer |
| alice's account | Not locked | Active |
| Audit log | Entry per attempt | 13 `PERMISSION_DENIED` rows |

**Evidence.** `docs/evidence/5_privilege_misuse.txt`.
[Screenshot 5.1: 403 page for the viewer's delete request.]
[Screenshot 5.2: 403 page for a normal user at `/admin/`.]

**Limitation and fix.** By policy the administrator can still lock any
account and read all audit metadata. A malicious administrator with access to
the server itself is outside what the web application can prevent. Fix
options: require two administrators for sensitive actions, and send the audit
log to a system the administrator cannot change.

## Scenario 6: Access after revocation

**Threat and asset.** A user whose access was withdrawn keeps using an old
session, an old share link or saved key material. Asset:
`project_plan_FAKE.txt` after bob is revoked.

**Steps.**
1. While authorised, bob opens the page, uses a share link created by alice,
   downloads the file and (as a malicious client) saves the DEK.
2. alice revokes bob with the hard-revoke option.
3. bob refreshes the page in his existing session and retries the download.
4. bob opens the old share link.
5. bob logs in again in a new browser.
6. bob tries the saved DEK on the file now in storage.

| Check | Expected | Actual |
|---|---|---|
| Before revocation | Access works | 200 for the page; link redirects to the document |
| Old session after revocation | Denied | 404 for page and download |
| Old share link | Denied | 404 |
| New login | Denied | 404 |
| Database rows for bob | Removed | ACL rows 0; wrapped DEK rows 0 |
| Saved DEK on the stored file | Fails | AES-GCM authentication failed |
| Owner's access | Unaffected | Integrity verified |

**Evidence.** `docs/evidence/6_revocation.txt`.
[Screenshot 6.1: alice's share panel before and after the revoke.]
[Screenshot 6.2: bob's 404 after refreshing.]

**Limitation and fix.** Revocation works only forwards: the copy bob
downloaded earlier remains with him and cannot be recalled. A soft revoke
without key rotation would leave the file under the old DEK. Fix in place:
the hard-revoke option. Preventing copies would need document rights
management in the viewer, which is outside the scope.

## Scenario 7: Audit tampering

**Threat and asset.** An insider with direct database access edits or
deletes audit rows to hide actions. Asset: integrity of the audit trail.

**Steps.**
1. carol produces two `PERMISSION_DENIED` rows. The chain verifies.
2. The attacker runs an SQL `UPDATE` on one of those rows.
3. The attacker drops the triggers and repeats the `UPDATE`, changing the row
   to a harmless-looking `VIEW` with result `OK`.
4. Verification is run from code and from the admin page.
5. The row is restored to its original values and then deleted with SQL.
6. Verification is run again.

| Check | Expected | Actual |
|---|---|---|
| Chain before the attack | OK | OK, 11 rows checked |
| `UPDATE` with triggers in place | Refused | "audit_log is append-only" |
| Edited row after dropping the triggers | Flagged | Broken at the edited row: "content changed" |
| Admin page | Shows the break | "Chain BROKEN at row 10" |
| Deleted row | Flagged | Broken at the following row: "link broken" |

**Evidence.** `docs/evidence/7_audit_tamper.txt`.
[Screenshot 7.1: `sqlite3` session editing the row.]
[Screenshot 7.2: admin page with the red "Chain BROKEN" alert.]

**Limitation and fix.** An attacker who holds both the database and
`AUDIT_KEY` can rebuild a valid chain, and deleting only the newest rows
leaves a shorter valid chain. Fix: export the chain head hash, which the
verification page displays, to a system the attacker cannot modify, and
compare it at the next verification. In production the log would also be
streamed to an external write-once store.

## Automated test coverage

| File | Tests | Covers |
|---|---|---|
| `tests/test_crypto.py` | 24 | Round trips, wrong-key failures, tamper detection, key wrapping, signatures |
| `tests/test_documents.py` | 15 | Ciphertext-only storage, download, tampering variants, delete, edit, key rotation, path traversal |
| `tests/test_access_control.py` | 30 | IDOR, privilege escalation, admin isolation, revocation, expiry, share links, lockout, sessions, CSRF, headers, password change, recovery, TOTP |
| `tests/test_audit.py` | 12 | Chain validity, triggers, edit, delete, reorder, forged hash, wrong key, no secrets in the log, suspicious activity, admin verification |
