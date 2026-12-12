"""Password hashing, password policy and session token helpers."""
import hashlib
import re
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# Argon2id with library defaults (OWASP-aligned memory-hard parameters).
_hasher = PasswordHasher()

# Used to equalise timing when a username does not exist.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))

UNUSABLE_PASSWORD = "!unusable"

PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    if not password_hash or password_hash == UNUSABLE_PASSWORD:
        # Still spend the hashing cost to avoid a timing oracle.
        try:
            _hasher.verify(_DUMMY_HASH, password)
        except VerificationError:
            pass
        return False
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_policy_errors(password: str, *, username: str | None = None) -> list[str]:
    """Return a list of human readable policy violations (empty list = compliant)."""
    errors: list[str] = []
    if len(password) < PASSWORD_MIN_LENGTH:
        errors.append(f"Must be at least {PASSWORD_MIN_LENGTH} characters long.")
    if len(password) > PASSWORD_MAX_LENGTH:
        errors.append(f"Must be at most {PASSWORD_MAX_LENGTH} characters long.")
    if not re.search(r"[a-z]", password):
        errors.append("Must contain a lowercase letter.")
    if not re.search(r"[A-Z]", password):
        errors.append("Must contain an uppercase letter.")
    if not re.search(r"\d", password):
        errors.append("Must contain a digit.")
    if not re.search(r"[^A-Za-z0-9]", password):
        errors.append("Must contain a special character.")
    if username and username.lower() in password.lower():
        errors.append("Must not contain your username.")
    return errors


def generate_session_token() -> str:
    return secrets.token_urlsafe(32)


def hash_session_token(token: str) -> str:
    """Only the SHA-256 of a session token is stored; a DB leak does not leak sessions."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_temporary_password() -> str:
    # Guaranteed to satisfy the policy.
    return f"Tmp-{secrets.token_urlsafe(12)}-9a"
