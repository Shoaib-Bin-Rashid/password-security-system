"""A small user directory with registration, login and lockout."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

from .passwords import PasswordError, hash_password, needs_rehash, verify_password


class AuthError(Exception):
    """Login or account action failed. The message is safe to show."""


@dataclass
class _User:
    password_hash: str
    failures: int = 0
    locked_until: float = 0.0


@dataclass
class Users:
    """Accounts in memory. Swap the dict for a database to make it real.

    After `max_failures` wrong passwords the account is locked for `lock_seconds`.
    A correct password (or the wait) clears it, so one forgetful person is not shut out for good,
    and a wrong password reveals nothing different from an unknown user.
    """

    max_failures: int = 5
    lock_seconds: float = 900.0
    now: Callable[[], float] = time.time
    _users: dict[str, _User] = field(default_factory=dict)

    def register(self, username: str, password: str) -> None:
        name = self._clean(username)
        if name in self._users:
            raise AuthError('That username is taken.')
        self._users[name] = _User(hash_password(password))

    def login(self, username: str, password: str) -> None:
        name = self._clean(username)
        user = self._users.get(name)
        # Do the work even for an unknown user, so the answer takes about the same time.
        reference = user.password_hash if user else '$'.join(['scrypt', '32768', '8', '1', 'AA==', 'AA=='])
        if user and self.now() < user.locked_until:
            raise AuthError('Too many tries. Wait a while and try again.')
        if not verify_password(password, reference) or user is None:
            if user is not None:
                user.failures += 1
                if user.failures >= self.max_failures:
                    user.locked_until = self.now() + self.lock_seconds
                    user.failures = 0
            raise AuthError('Username or password is wrong.')
        user.failures = 0
        user.locked_until = 0.0
        if needs_rehash(user.password_hash):  # upgrade the stored hash while we have the password
            user.password_hash = hash_password(password)

    def change_password(self, username: str, old: str, new: str) -> None:
        self.login(username, old)
        self._users[self._clean(username)].password_hash = hash_password(new)

    def is_locked(self, username: str) -> bool:
        user = self._users.get(self._clean(username))
        return bool(user and self.now() < user.locked_until)

    def unlock(self, username: str) -> None:
        if user := self._users.get(self._clean(username)):
            user.failures, user.locked_until = 0, 0.0

    def remove(self, username: str) -> None:
        self._users.pop(self._clean(username), None)

    @staticmethod
    def _clean(username: str) -> str:
        if not isinstance(username, str) or not username.strip():
            raise AuthError('A username is needed.')
        return username.strip().lower()


__all__ = ['Users', 'AuthError', 'PasswordError']
