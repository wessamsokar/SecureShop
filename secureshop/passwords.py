"""Password hashing with Argon2id (argon2-cffi library).

Topic 8 (Stage 3) will add the policy checks and the naive version.
"""
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_hasher = PasswordHasher()  # Argon2id, random salt per hash, library defaults


def hash_password(plain):
    return _hasher.hash(plain)


def verify_password(stored_hash, plain):
    """True if the password matches. Never raises for a wrong password."""
    try:
        return _hasher.verify(stored_hash, plain)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(stored_hash):
    return _hasher.check_needs_rehash(stored_hash)
