"""
rainbow.py
----------
Logic for the Rainbow Table Simulation page (Feature 4).

Builds a miniature precomputed hash->password lookup table from a
common-password wordlist, then lets the user "attack" a hash by
searching the table — demonstrating why unsalted hashes are crackable
in O(1) lookup time, and why salted hashes defeat this entirely.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from typing import Optional

from modules.utilities import generate_salt, load_wordlist

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")
WORDLIST_PATH = os.path.join(DATA_DIR, "common_passwords.txt")
RAINBOW_TABLE_PATH = os.path.join(DATA_DIR, "rainbow_table.json")


@dataclass
class RainbowLookupResult:
    """Result of searching the rainbow table for a given hash."""

    query_hash: str
    found: bool
    recovered_password: Optional[str]
    was_salted: bool


def build_rainbow_table(wordlist_path: str = WORDLIST_PATH) -> dict[str, str]:
    """
    Build a precomputed SHA256 hash -> plaintext password lookup table.

    Args:
        wordlist_path: Path to newline-delimited common passwords file.

    Returns:
        Dictionary mapping hex digest -> original plaintext password.
    """
    passwords = load_wordlist(wordlist_path)
    table: dict[str, str] = {}
    for pwd in passwords:
        digest = hashlib.sha256(pwd.encode("utf-8")).hexdigest()
        table[digest] = pwd
    return table


def save_rainbow_table(
    table: dict[str, str], output_path: str = RAINBOW_TABLE_PATH
) -> None:
    """
    Persist a rainbow table to disk as JSON.

    Args:
        table: The hash -> password dictionary to save.
        output_path: Destination JSON file path.
    """
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(table, f, indent=2)


def load_rainbow_table(input_path: str = RAINBOW_TABLE_PATH) -> dict[str, str]:
    """
    Load a previously saved rainbow table from disk. Builds and saves a
    fresh one automatically if the file does not yet exist.

    Args:
        input_path: Path to the rainbow table JSON file.

    Returns:
        Dictionary mapping hex digest -> original plaintext password.
    """
    if not os.path.exists(input_path):
        table = build_rainbow_table()
        save_rainbow_table(table, input_path)
        return table

    with open(input_path, "r", encoding="utf-8") as f:
        return json.load(f)


def lookup_hash(query_hash: str, table: dict[str, str]) -> RainbowLookupResult:
    """
    Search the rainbow table for a matching unsalted hash.

    Args:
        query_hash: The SHA256 hex digest to search for.
        table: Precomputed hash -> password rainbow table.

    Returns:
        RainbowLookupResult indicating whether the password was recovered.
    """
    query_hash = query_hash.strip().lower()
    if query_hash in table:
        return RainbowLookupResult(
            query_hash=query_hash,
            found=True,
            recovered_password=table[query_hash],
            was_salted=False,
        )
    return RainbowLookupResult(
        query_hash=query_hash,
        found=False,
        recovered_password=None,
        was_salted=False,
    )


def simulate_salted_lookup(password: str, table: dict[str, str]) -> RainbowLookupResult:
    """
    Simulate attacking a SALTED hash with the same rainbow table, to show
    that even a common password like 'password' becomes unrecoverable
    once a random salt is introduced.

    Args:
        password: A plaintext password (e.g. one already in the wordlist).
        table: Precomputed hash -> password rainbow table.

    Returns:
        RainbowLookupResult that will always report found=False, proving
        the rainbow table is defeated by salting.
    """
    salt = generate_salt()
    salted_hash = hashlib.sha256(salt + password.encode("utf-8")).hexdigest()
    result = lookup_hash(salted_hash, table)
    result.was_salted = True
    return result
