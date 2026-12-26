"""Hashing and strength checks for one password."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import unicodedata

# scrypt work factors. N is the main cost; raise it as machines get faster.
_N, _R, _P, _KEY, _SALT = 1 << 15, 8, 1, 32, 16
_SCHEME = 'scrypt'

# A short list only catches the very worst. Use a real breached-password set in production.
COMMON = frozenset({'password', '123456', '12345678', 'qwerty', 'letmein', 'admin', 'welcome', 'iloveyou', 'abc123', 'password1'})


class PasswordError(ValueError):
    """The password does not meet the policy."""


def strength_problem(password: str, *, min_length: int = 10) -> str | None:
    """Return a human reason the password is too weak, or None if it is fine."""
    if not isinstance(password, str):
        raise TypeError('password must be a string')
    password = unicodedata.normalize('NFKC', password)
    if len(password) < min_length:
        return f'Use at least {min_length} characters.'
    if len(password) > 1024:
        return 'That password is too long.'
    if password.lower() in COMMON:
        return 'That password is too common.'
    if len(set(password)) < 5:
        return 'Use more different characters, not one repeated.'
    return None


def _derive(password: str, salt: bytes) -> bytes:
    text = unicodedata.normalize('NFKC', password).encode('utf-8')
    return hashlib.scrypt(text, salt=salt, n=_N, r=_R, p=_P, dklen=_KEY, maxmem=128 * _N * _R + (1 << 20))


def hash_password(password: str, *, check: bool = True, min_length: int = 10) -> str:
    """Return a self-describing hash string: scheme$N$r$p$salt$key, all base64."""
    if check and (problem := strength_problem(password, min_length=min_length)):
        raise PasswordError(problem)
    salt = secrets.token_bytes(_SALT)
    key = _derive(password, salt)
    b64 = lambda raw: base64.b64encode(raw).decode()
    return f'{_SCHEME}${_N}${_R}${_P}${b64(salt)}${b64(key)}'


def verify_password(password: str, stored: str) -> bool:
    """True if the password matches the stored hash. Constant time for a given stored value."""
    try:
        scheme, n, r, p, salt_b64, key_b64 = stored.split('$')
        if scheme != _SCHEME:
            return False
        salt, expected = base64.b64decode(salt_b64), base64.b64decode(key_b64)
        text = unicodedata.normalize('NFKC', password).encode('utf-8')
        got = hashlib.scrypt(text, salt=salt, n=int(n), r=int(r), p=int(p), dklen=len(expected), maxmem=128 * int(n) * int(r) + (1 << 20))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got, expected)


def needs_rehash(stored: str) -> bool:
    """True if the hash used weaker settings than the current ones, so it should be renewed at next login."""
    try:
        scheme, n, r, p, _, _ = stored.split('$')
        return scheme != _SCHEME or (int(n), int(r), int(p)) != (_N, _R, _P)
    except ValueError:
        return True
