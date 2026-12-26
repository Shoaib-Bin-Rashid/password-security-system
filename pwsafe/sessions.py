"""Short-lived sessions, kept only by the hash of their token."""
from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass, field
from typing import Callable


@dataclass
class _Session:
    user: str
    expires_at: float


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


@dataclass
class SessionStore:
    """Hands out opaque tokens and remembers only their SHA-256, so a leak of the store reveals no usable token."""

    ttl_seconds: float = 3600.0
    now: Callable[[], float] = time.time
    _by_hash: dict[str, _Session] = field(default_factory=dict)

    def open(self, user: str) -> str:
        self._drop_expired()
        token = secrets.token_urlsafe(32)
        self._by_hash[_hash(token)] = _Session(user, self.now() + self.ttl_seconds)
        return token

    def user_of(self, token: str) -> str | None:
        session = self._by_hash.get(_hash(token))
        if session is None:
            return None
        if self.now() > session.expires_at:
            self._by_hash.pop(_hash(token), None)
            return None
        return session.user

    def is_valid(self, token: str) -> bool:
        return self.user_of(token) is not None

    def refresh(self, token: str) -> bool:
        """Give a live session a fresh expiry. Returns False if it is unknown or already expired."""
        if self.user_of(token) is None:
            return False
        self._by_hash[_hash(token)].expires_at = self.now() + self.ttl_seconds
        return True

    def revoke(self, token: str) -> None:
        self._by_hash.pop(_hash(token), None)

    def revoke_user(self, user: str) -> int:
        """End every session of one user, e.g. after a password change. Returns how many were ended."""
        gone = [h for h, s in self._by_hash.items() if s.user == user]
        for h in gone:
            del self._by_hash[h]
        return len(gone)

    def _drop_expired(self) -> None:
        now = self.now()
        for h in [h for h, s in self._by_hash.items() if now > s.expires_at]:
            del self._by_hash[h]
