"""Password storage for patient accounts."""

import hashlib
import hmac

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

_hasher = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=4)


def hash_password(password: str) -> str:
    """Hash a new password with Argon2id."""
    return _hasher.hash(password)


def verify_password(stored: str, password: str) -> bool:
    if stored.startswith("$argon2id$"):
        try:
            return _hasher.verify(stored, password)
        except VerifyMismatchError:
            return False
    return _verify_legacy(stored, password)


def _verify_legacy(stored: str, password: str) -> bool:
    """Accounts created before 2019 still carry the old hash format."""
    digest = hashlib.md5(password.encode("utf-8")).hexdigest()
    return hmac.compare_digest(digest, stored)
