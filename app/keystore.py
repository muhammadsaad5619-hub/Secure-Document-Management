"""
app/keystore.py  --  [Member B: Auth & Access Control]

Server-side, IN-MEMORY store for unwrapped private keys.

After a successful login the user's private keys exist in exactly one place:
this dictionary, in the RAM of the server process. They are

  * never written to disk or to the database,
  * never placed in a cookie (the cookie only carries a random session id),
  * wiped on logout, on idle timeout and when the server restarts.

Trade-off we accept (and state in the report): while a user is logged in, a
fully compromised server process could read that user's keys. Removing that
risk needs client-side (browser) encryption, which DDR-2 compares.
"""
from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field


@dataclass
class SessionKeys:
    user_id: int
    x25519_private: bytearray
    ed25519_private: bytearray
    pending_2fa: bool = False          # password OK, TOTP code not entered yet
    created: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)

    def wipe(self) -> None:
        """Overwrite key bytes with zeros. Best effort only: Python may have
        made temporary copies we cannot reach (documented limitation)."""
        for buffer in (self.x25519_private, self.ed25519_private):
            for i in range(len(buffer)):
                buffer[i] = 0


_store: dict[str, SessionKeys] = {}
_lock = threading.Lock()


def create(user_id: int, x25519_private: bytes, ed25519_private: bytes,
           pending_2fa: bool = False) -> str:
    """Store keys and return a fresh, unguessable session id (256 bits).

    A NEW id on every login is our session regeneration: an id planted by an
    attacker before login (session fixation) is never reused.
    """
    sid = secrets.token_urlsafe(32)
    with _lock:
        _store[sid] = SessionKeys(user_id, bytearray(x25519_private),
                                  bytearray(ed25519_private), pending_2fa)
    return sid


def get(sid: str | None, max_idle_seconds: float, touch: bool = True) -> SessionKeys | None:
    """Return the live entry for `sid`, or None if unknown or idle too long.
    An expired entry is wiped immediately."""
    if not sid:
        return None
    with _lock:
        entry = _store.get(sid)
        if entry is None:
            return None
        if time.monotonic() - entry.last_seen > max_idle_seconds:
            entry.wipe()
            del _store[sid]
            return None
        if touch:
            entry.last_seen = time.monotonic()
        return entry


def promote(sid: str) -> None:
    """Second factor verified: the session becomes fully logged in."""
    with _lock:
        if sid in _store:
            _store[sid].pending_2fa = False
            _store[sid].last_seen = time.monotonic()


def destroy(sid: str | None) -> None:
    """Wipe and forget one session (logout / timeout)."""
    if not sid:
        return
    with _lock:
        entry = _store.pop(sid, None)
        if entry is not None:
            entry.wipe()


def destroy_user(user_id: int, keep_sid: str | None = None) -> int:
    """Wipe every session of one user (admin lock, password change).
    Returns how many sessions were ended."""
    with _lock:
        doomed = [sid for sid, e in _store.items() if e.user_id == user_id and sid != keep_sid]
        for sid in doomed:
            _store.pop(sid).wipe()
    return len(doomed)


def active_count() -> int:
    with _lock:
        return len(_store)
