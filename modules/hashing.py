"""
hashing.py
----------
Core hashing engine for the Password Security Lab.

Provides a consistent interface across seven password hashing approaches,
ranging from insecure legacy digests (MD5, SHA1) to modern, purpose-built
password hashing functions (bcrypt, Argon2, PBKDF2).

Every function returns a HashResult dataclass so the UI layer can treat
all algorithms uniformly.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Optional

import bcrypt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from modules.utilities import generate_salt, timed, format_bytes_as_hex

# --------------------------------------------------------------------------
# Static metadata used by comparison tables (Feature 2) and best-practice
# recommendations (Feature 8). Centralized here so every page reads from
# a single source of truth instead of duplicating strings.
# --------------------------------------------------------------------------

ALGORITHM_INFO: dict[str, dict[str, object]] = {
    "MD5": {
        "hash_length_bits": 128,
        "salt_support": "Manual only",
        "key_stretching": False,
        "memory_hard": False,
        "speed": "Extremely Fast",
        "security": "Broken",
        "production_ready": False,
        "recommended": False,
        "description": (
            "MD5 is a fast, general-purpose cryptographic digest designed "
            "for data integrity checks, not password storage. It is "
            "cryptographically broken (collision attacks are practical) "
            "and its speed makes brute-forcing billions of guesses per "
            "second trivial on consumer GPUs."
        ),
    },
    "SHA1": {
        "hash_length_bits": 160,
        "salt_support": "Manual only",
        "key_stretching": False,
        "memory_hard": False,
        "speed": "Extremely Fast",
        "security": "Broken",
        "production_ready": False,
        "recommended": False,
        "description": (
            "SHA1 improves on MD5's digest size but shares the same core "
            "flaw for password storage: it is a fast general-purpose hash. "
            "Google demonstrated a practical collision attack in 2017 "
            "(SHAttered). Never use for passwords."
        ),
    },
    "SHA256": {
        "hash_length_bits": 256,
        "salt_support": "Manual only",
        "key_stretching": False,
        "memory_hard": False,
        "speed": "Very Fast",
        "security": "Weak (for passwords)",
        "production_ready": False,
        "recommended": False,
        "description": (
            "SHA256 is cryptographically sound and widely used for data "
            "integrity, blockchain, and TLS certificates. But it is still "
            "a fast general-purpose hash with no built-in salting or "
            "iteration count, so it remains unsuitable for password storage."
        ),
    },
    "SHA512": {
        "hash_length_bits": 512,
        "salt_support": "Manual only",
        "key_stretching": False,
        "memory_hard": False,
        "speed": "Very Fast",
        "security": "Weak (for passwords)",
        "production_ready": False,
        "recommended": False,
        "description": (
            "SHA512 offers a larger digest and slightly more per-block "
            "compute than SHA256, but the fundamental problem is identical: "
            "no built-in slowdown mechanism means fast offline cracking."
        ),
    },
    "PBKDF2": {
        "hash_length_bits": 256,
        "salt_support": "Built-in",
        "key_stretching": True,
        "memory_hard": False,
        "speed": "Configurable (Slow)",
        "security": "Good",
        "production_ready": True,
        "recommended": True,
        "description": (
            "PBKDF2 (Password-Based Key Derivation Function 2) applies "
            "HMAC-SHA256 thousands of times to deliberately slow down "
            "hashing. It is NIST-approved and FIPS-140 compliant, though "
            "it is not memory-hard, making it somewhat vulnerable to "
            "GPU/ASIC acceleration compared to Argon2."
        ),
    },
    "bcrypt": {
        "hash_length_bits": 184,
        "salt_support": "Built-in (automatic)",
        "key_stretching": True,
        "memory_hard": False,
        "speed": "Slow (tunable cost factor)",
        "security": "Strong",
        "production_ready": True,
        "recommended": True,
        "description": (
            "bcrypt is a battle-tested, purpose-built password hashing "
            "function based on the Blowfish cipher. It auto-generates and "
            "embeds a salt, and its 'cost factor' controls how slow "
            "hashing is, letting you scale difficulty as hardware improves."
        ),
    },
    "Argon2": {
        "hash_length_bits": 256,
        "salt_support": "Built-in (automatic)",
        "key_stretching": True,
        "memory_hard": True,
        "speed": "Slow (tunable time/memory/parallelism)",
        "security": "Best-in-class",
        "production_ready": True,
        "recommended": True,
        "description": (
            "Argon2 won the 2015 Password Hashing Competition and is the "
            "OWASP-recommended default. Its Argon2id variant is memory-hard, "
            "meaning it resists GPU/ASIC cracking rigs by forcing large "
            "memory allocation per hash attempt, not just CPU time."
        ),
    },
}


@dataclass
class HashResult:
    """Uniform result object returned by every hashing function."""

    algorithm: str
    hash_value: str
    salt_hex: Optional[str]
    elapsed_seconds: float
    hash_length_chars: int = field(init=False)

    def __post_init__(self) -> None:
        self.hash_length_chars = len(self.hash_value)


# --------------------------------------------------------------------------
# Legacy / general-purpose digests (insecure for password storage)
# --------------------------------------------------------------------------


def hash_md5(password: str, salt: Optional[bytes] = None) -> HashResult:
    """
    Hash a password using MD5 (insecure - for educational comparison only).

    Args:
        password: Plaintext password to hash.
        salt: Optional salt bytes to prepend. If None, no salt is used,
            demonstrating why identical passwords produce identical hashes.

    Returns:
        HashResult with the hex digest and timing information.
    """

    @timed
    def _compute() -> str:
        data = (salt or b"") + password.encode("utf-8")
        return hashlib.md5(data).hexdigest()

    digest, elapsed = _compute()
    return HashResult(
        algorithm="MD5",
        hash_value=digest,
        salt_hex=format_bytes_as_hex(salt) if salt else None,
        elapsed_seconds=elapsed,
    )


def hash_sha1(password: str, salt: Optional[bytes] = None) -> HashResult:
    """
    Hash a password using SHA1 (insecure - for educational comparison only).

    Args:
        password: Plaintext password to hash.
        salt: Optional salt bytes to prepend.

    Returns:
        HashResult with the hex digest and timing information.
    """

    @timed
    def _compute() -> str:
        data = (salt or b"") + password.encode("utf-8")
        return hashlib.sha1(data).hexdigest()

    digest, elapsed = _compute()
    return HashResult(
        algorithm="SHA1",
        hash_value=digest,
        salt_hex=format_bytes_as_hex(salt) if salt else None,
        elapsed_seconds=elapsed,
    )


def hash_sha256(password: str, salt: Optional[bytes] = None) -> HashResult:
    """
    Hash a password using SHA256 (fast digest, unsuitable alone for passwords).

    Args:
        password: Plaintext password to hash.
        salt: Optional salt bytes to prepend.

    Returns:
        HashResult with the hex digest and timing information.
    """

    @timed
    def _compute() -> str:
        data = (salt or b"") + password.encode("utf-8")
        return hashlib.sha256(data).hexdigest()

    digest, elapsed = _compute()
    return HashResult(
        algorithm="SHA256",
        hash_value=digest,
        salt_hex=format_bytes_as_hex(salt) if salt else None,
        elapsed_seconds=elapsed,
    )


def hash_sha512(password: str, salt: Optional[bytes] = None) -> HashResult:
    """
    Hash a password using SHA512 (fast digest, unsuitable alone for passwords).

    Args:
        password: Plaintext password to hash.
        salt: Optional salt bytes to prepend.

    Returns:
        HashResult with the hex digest and timing information.
    """

    @timed
    def _compute() -> str:
        data = (salt or b"") + password.encode("utf-8")
        return hashlib.sha512(data).hexdigest()

    digest, elapsed = _compute()
    return HashResult(
        algorithm="SHA512",
        hash_value=digest,
        salt_hex=format_bytes_as_hex(salt) if salt else None,
        elapsed_seconds=elapsed,
    )


# --------------------------------------------------------------------------
# Purpose-built password hashing functions (production-appropriate)
# --------------------------------------------------------------------------


def hash_pbkdf2(
    password: str,
    salt: Optional[bytes] = None,
    iterations: int = 100_000,
) -> HashResult:
    """
    Hash a password using PBKDF2-HMAC-SHA256.

    Args:
        password: Plaintext password to hash.
        salt: Optional salt bytes. A secure random salt is generated if None.
        iterations: Number of HMAC rounds (higher = slower = more secure).
            NIST SP 800-132 recommends a minimum of 10,000; OWASP currently
            recommends 600,000+ for PBKDF2-HMAC-SHA256 as of 2023 guidance.

    Returns:
        HashResult with the hex digest, salt used, and timing information.
    """
    if salt is None:
        salt = generate_salt()

    @timed
    def _compute() -> str:
        derived = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, iterations
        )
        return derived.hex()

    digest, elapsed = _compute()
    return HashResult(
        algorithm="PBKDF2",
        hash_value=digest,
        salt_hex=format_bytes_as_hex(salt),
        elapsed_seconds=elapsed,
    )


def hash_bcrypt(password: str, cost_factor: int = 12) -> HashResult:
    """
    Hash a password using bcrypt.

    bcrypt manages its own salt internally (embedded in the output string),
    so no separate salt parameter is exposed.

    Args:
        password: Plaintext password to hash.
        cost_factor: log2 of the number of rounds (default 12, OWASP minimum
            recommendation as of 2023). Each +1 doubles computation time.

    Returns:
        HashResult with the bcrypt hash string (salt embedded) and timing.
    """

    @timed
    def _compute() -> bytes:
        salt = bcrypt.gensalt(rounds=cost_factor)
        return bcrypt.hashpw(password.encode("utf-8"), salt)

    digest_bytes, elapsed = _compute()
    digest = digest_bytes.decode("utf-8")

    # bcrypt embeds its salt in the hash string itself (chars 7-29)
    embedded_salt = digest[7:29] if len(digest) >= 29 else None

    return HashResult(
        algorithm="bcrypt",
        hash_value=digest,
        salt_hex=embedded_salt,
        elapsed_seconds=elapsed,
    )


def hash_argon2(
    password: str,
    time_cost: int = 3,
    memory_cost_kib: int = 65536,
    parallelism: int = 4,
) -> HashResult:
    """
    Hash a password using Argon2id (memory-hard, OWASP-recommended default).

    Argon2 manages its own salt internally (embedded in the encoded output),
    so no separate salt parameter is exposed.

    Args:
        password: Plaintext password to hash.
        time_cost: Number of iterations (default 3, per OWASP guidance).
        memory_cost_kib: Memory usage in KiB (default 65536 KiB = 64 MiB).
        parallelism: Number of parallel threads (default 4).

    Returns:
        HashResult with the Argon2 encoded hash string and timing.
    """
    hasher = PasswordHasher(
        time_cost=time_cost,
        memory_cost=memory_cost_kib,
        parallelism=parallelism,
    )

    @timed
    def _compute() -> str:
        return hasher.hash(password)

    digest, elapsed = _compute()

    # Argon2's encoded string embeds its salt in base64 form within
    # the $argon2id$...$<salt>$<hash> structure.
    parts = digest.split("$")
    embedded_salt = parts[-2] if len(parts) >= 2 else None

    return HashResult(
        algorithm="Argon2",
        hash_value=digest,
        salt_hex=embedded_salt,
        elapsed_seconds=elapsed,
    )


def verify_argon2(password: str, encoded_hash: str) -> bool:
    """
    Verify a plaintext password against an Argon2 encoded hash.

    Args:
        password: Plaintext password to check.
        encoded_hash: Previously generated Argon2 hash string.

    Returns:
        True if the password matches, False otherwise.
    """
    hasher = PasswordHasher()
    try:
        hasher.verify(encoded_hash, password)
        return True
    except VerifyMismatchError:
        return False


def verify_bcrypt(password: str, hash_value: str) -> bool:
    """
    Verify a plaintext password against a bcrypt hash.

    Args:
        password: Plaintext password to check.
        hash_value: Previously generated bcrypt hash string.

    Returns:
        True if the password matches, False otherwise.
    """
    return bcrypt.checkpw(password.encode("utf-8"), hash_value.encode("utf-8"))


# Registry mapping algorithm name -> callable, used by benchmark.py and
# the comparison page to iterate over all algorithms generically.
ALL_ALGORITHMS: dict[str, str] = {
    "MD5": "hash_md5",
    "SHA1": "hash_sha1",
    "SHA256": "hash_sha256",
    "SHA512": "hash_sha512",
    "PBKDF2": "hash_pbkdf2",
    "bcrypt": "hash_bcrypt",
    "Argon2": "hash_argon2",
}
