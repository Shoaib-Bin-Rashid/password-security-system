# pwsafe

A small, readable reference for how to store passwords and keep sessions safely. It is made for learning and for reuse in small tools, not as a full authentication server.

[![CI](https://github.com/Shoaib-Bin-Rashid/password-security-system/actions/workflows/ci.yml/badge.svg)](https://github.com/Shoaib-Bin-Rashid/password-security-system/actions/workflows/ci.yml)

## What it shows

| Part | What it does |
| --- | --- |
| `passwords` | Salted **scrypt** hashing, a self-describing hash string, constant-time compare, a strength check, and `needs_rehash` to raise the cost later |
| `users` | Register, login and change password, with a **lockout** after repeated failures that a correct password or a wait clears. A wrong password looks the same as an unknown user, in message and in time |
| `sessions` | Short-lived tokens kept only by their **SHA-256**, so the store holds nothing a thief could reuse. Expiry, refresh, single and per-user revoke |

## Use it

```python
from pwsafe import Users, SessionStore

users = Users()
users.register("alice", "mango-river-42")
users.login("alice", "mango-river-42")          # raises AuthError if wrong or locked

sessions = SessionStore(ttl_seconds=3600)
token = sessions.open("alice")                    # give this to the client
assert sessions.user_of(token) == "alice"
sessions.revoke_user("alice")                     # e.g. after a password change
```

A stored hash looks like `scrypt$32768$8$1$<salt>$<key>`, all base64. Everything needed to check it, except the password, is inside the string.

## What it is not

- Not a login server: there is no HTTP, no CSRF handling and no password-reset email.
- The common-password list is tiny. For real use, check against a large breached-password set.
- Accounts and sessions live in memory. Put them in a database to keep them.
- scrypt parameters are set for a server; tune them to your machine.

## Test it

```bash
pip install -e ".[test]"
python -m pytest -q
```

## Licence

[MIT](LICENSE).
