import time

import pytest

from pwsafe import (AuthError, PasswordError, SessionStore, Users, hash_password,
                    needs_rehash, strength_problem, verify_password)

GOOD = 'mango-river-42'


class Clock:
    def __init__(self): self.t = 1_000_000.0
    def __call__(self): return self.t
    def tick(self, s): self.t += s


def test_strength_rules():
    assert strength_problem(GOOD) is None
    assert 'at least' in strength_problem('short')
    assert 'common' in strength_problem('password1', min_length=6)
    assert 'different' in strength_problem('aaaaaaaaaaaa')
    with pytest.raises(TypeError):
        strength_problem(1234)  # type: ignore[arg-type]


def test_hash_is_salted_and_verifies():
    a, b = hash_password(GOOD), hash_password(GOOD)
    assert a != b  # different salt each time
    assert GOOD not in a and 'scrypt$' in a
    assert verify_password(GOOD, a)
    assert not verify_password('wrong-password', a)
    assert not verify_password(GOOD, 'not-a-hash')
    assert not verify_password(GOOD, a.replace('scrypt', 'md5'))


def test_weak_password_refused_unless_disabled():
    with pytest.raises(PasswordError):
        hash_password('123456')
    assert verify_password('123456', hash_password('123456', check=False))


def test_needs_rehash():
    assert needs_rehash('md5$1$1$1$AA==$AA==')
    assert needs_rehash('broken')
    assert not needs_rehash(hash_password(GOOD))


def test_register_login_change():
    users = Users()
    users.register('Alice', GOOD)
    users.login('alice', GOOD)  # username is case-insensitive
    with pytest.raises(AuthError):
        users.register('alice', GOOD)
    with pytest.raises(AuthError):
        users.login('alice', 'wrong-password')
    users.change_password('alice', GOOD, 'another-river-7')
    users.login('alice', 'another-river-7')
    with pytest.raises(AuthError):
        users.login('alice', GOOD)


def test_unknown_user_looks_like_a_wrong_password():
    users = Users()
    with pytest.raises(AuthError) as a:
        users.login('ghost', GOOD)
    users.register('real', GOOD)
    with pytest.raises(AuthError) as b:
        users.login('real', 'wrong-password')
    assert str(a.value) == str(b.value)


def test_lockout_then_recovers():
    clock = Clock()
    users = Users(max_failures=3, lock_seconds=900, now=clock)
    users.register('bob', GOOD)
    for _ in range(3):
        with pytest.raises(AuthError, match='wrong'):
            users.login('bob', 'wrong-password')
    assert users.is_locked('bob')
    with pytest.raises(AuthError, match='Wait'):
        users.login('bob', GOOD)  # right password is refused while locked
    clock.tick(901)
    users.login('bob', GOOD)  # lock has passed
    assert not users.is_locked('bob')


def test_unlock_clears_the_lock():
    users = Users(max_failures=1)
    users.register('cara', GOOD)
    with pytest.raises(AuthError):
        users.login('cara', 'wrong-password')
    assert users.is_locked('cara')
    users.unlock('cara')
    users.login('cara', GOOD)


def test_sessions_hashed_expire_and_revoke():
    clock = Clock()
    store = SessionStore(ttl_seconds=100, now=clock)
    token = store.open('alice')
    assert store.user_of(token) == 'alice'
    assert token not in store._by_hash  # only the hash is kept
    assert all(token != h for h in store._by_hash)
    clock.tick(101)
    assert store.user_of(token) is None  # expired
    again = store.open('alice')
    store.revoke(again)
    assert not store.is_valid(again)


def test_refresh_and_revoke_user():
    clock = Clock()
    store = SessionStore(ttl_seconds=100, now=clock)
    token = store.open('alice')
    clock.tick(80)
    assert store.refresh(token)
    clock.tick(80)
    assert store.is_valid(token)  # refresh kept it alive past the first expiry
    other = store.open('alice')
    assert store.revoke_user('alice') == 2
    assert not store.is_valid(token) and not store.is_valid(other)
    assert not store.refresh('made-up-token')
