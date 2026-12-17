"""Making, tidying and hashing a device password."""

import hashlib
import re
import secrets

# Without the characters that are easy to mix up: i l o 0 1.
ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
LENGTH = 16


def generate() -> str:
    """A new password, in fours to make it easy to type: abcd-efgh-jkmn-pqrs."""
    letters = "".join(secrets.choice(ALPHABET) for _ in range(LENGTH))
    return "-".join(letters[i : i + 4] for i in range(0, LENGTH, 4))


def digest(password: str) -> str:
    """What is stored. A fast hash is enough for a random password (README: Choices worth knowing)."""
    tidy = re.sub(r"[\s-]", "", password).lower()
    return hashlib.sha256(tidy.encode()).hexdigest()
