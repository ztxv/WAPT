from argon2 import PasswordHasher
from argon2.exceptions import VerificationError

hasher = PasswordHasher()
# Checked when nobody has that email, so the answer takes just as long.
DUMMY_HASH = hasher.hash("no account has this password")


def hash_password(password: str) -> str:
    return hasher.hash(password)


def password_matches(password: str, stored: str | None) -> bool:
    try:
        return hasher.verify(stored or DUMMY_HASH, password) and stored is not None
    except VerificationError:
        return False
