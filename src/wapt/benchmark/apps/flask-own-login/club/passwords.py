import hashlib
import hmac
import os

ROUNDS = 600_000


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    return salt.hex() + ":" + hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ROUNDS).hex()


def password_fits(password: str, stored: str) -> bool:
    salt, _, expected = stored.partition(":")
    actual = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), ROUNDS)
    return hmac.compare_digest(actual, bytes.fromhex(expected))


# Checked when nobody has the email, so the answer takes just as long.
NOBODY = hash_password("no member has this password")
