"""pwsafe: a small, readable reference for safe password storage and sessions.

It is a teaching library, not a full authentication server. It shows how to
store a password (salted scrypt), compare it in constant time, lock an account
after repeated failures, and keep short-lived sessions by their hash.
"""
from .passwords import PasswordError, hash_password, needs_rehash, strength_problem, verify_password
from .sessions import SessionStore
from .users import AuthError, Users

__all__ = ['PasswordError', 'AuthError', 'Users', 'SessionStore', 'hash_password', 'verify_password', 'needs_rehash', 'strength_problem']
