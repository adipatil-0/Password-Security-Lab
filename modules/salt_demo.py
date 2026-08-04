"""
salt_demo.py
------------
Logic for the Salting Demonstration page (Feature 3).

Demonstrates why identical passwords produce identical unsalted hashes
(rainbow-table vulnerable) but unique salted hashes (rainbow-table safe).
"""

from __future__ import annotations

from dataclasses import dataclass

from modules.hashing import hash_sha256, HashResult
from modules.utilities import generate_salt


@dataclass
class SaltComparison:
    """Result bundle comparing unsalted vs salted hashing of the same password."""

    password: str
    unsalted_hash_1: HashResult
    unsalted_hash_2: HashResult
    salted_hash_1: HashResult
    salted_hash_2: HashResult
    unsalted_hashes_match: bool
    salted_hashes_match: bool


def run_salt_comparison(password: str) -> SaltComparison:
    """
    Hash the same password twice with no salt, then twice with fresh
    random salts each time, to visually demonstrate the security benefit
    of salting.

    Args:
        password: Plaintext password entered by the user.

    Returns:
        SaltComparison bundling all four hash results and match flags.
    """
    unsalted_1 = hash_sha256(password)
    unsalted_2 = hash_sha256(password)

    salted_1 = hash_sha256(password, generate_salt())
    salted_2 = hash_sha256(password, generate_salt())

    return SaltComparison(
        password=password,
        unsalted_hash_1=unsalted_1,
        unsalted_hash_2=unsalted_2,
        salted_hash_1=salted_1,
        salted_hash_2=salted_2,
        unsalted_hashes_match=(unsalted_1.hash_value == unsalted_2.hash_value),
        salted_hashes_match=(salted_1.hash_value == salted_2.hash_value),
    )


def explain_rainbow_table_failure() -> str:
    """
    Return an educational explanation of why salting defeats rainbow tables.

    Returns:
        Multi-paragraph explanation string for display in the UI.
    """
    return (
        "A rainbow table is a precomputed lookup of password -> hash pairs. "
        "An attacker builds it once, then instantly reverses any matching "
        "hash back into its original password.\n\n"
        "This only works because unsalted hashing is deterministic: the "
        "same input always produces the same output. So 'password123' "
        "always hashes to the same SHA256 digest, everywhere, forever — "
        "making it precomputable.\n\n"
        "Salting breaks this by mixing a unique random value into every "
        "hash operation. Now 'password123' produces a different hash for "
        "every single user, because every user has a different salt. "
        "An attacker's precomputed table becomes useless: they'd need a "
        "separate rainbow table per possible salt value, which is "
        "computationally infeasible for a 128-bit random salt space."
    )
