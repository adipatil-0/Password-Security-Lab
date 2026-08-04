"""
utilities.py
------------
Shared helper functions used across the Password Security Lab.

Contains:
    - Secure salt generation
    - Execution timing decorator
    - Formatting helpers (time, bytes -> hex, byte sizes)
    - Common password wordlist loader
"""

from __future__ import annotations

import functools
import secrets
import time
from typing import Any, Callable, TypeVar

T = TypeVar("T")


def generate_salt(length: int = 16) -> bytes:
    """
    Generate a cryptographically secure random salt.

    Args:
        length: Number of random bytes to generate (default 16 = 128 bits).

    Returns:
        Random bytes suitable for use as a cryptographic salt.
    """
    return secrets.token_bytes(length)


def generate_salt_hex(length: int = 16) -> str:
    """
    Generate a cryptographically secure random salt as a hex string.

    Args:
        length: Number of random bytes to generate before hex encoding.

    Returns:
        Hex-encoded salt string (2x length in characters).
    """
    return secrets.token_hex(length)


def timed(func: Callable[..., T]) -> Callable[..., tuple[T, float]]:
    """
    Decorator that measures execution time of a function.

    Wraps the return value into a tuple: (original_result, elapsed_seconds).

    Args:
        func: Any callable to be timed.

    Returns:
        Wrapped function returning (result, elapsed_time_in_seconds).
    """

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> tuple[T, float]:
        start = time.perf_counter()
        result = func(*args, **kwargs)
        elapsed = time.perf_counter() - start
        return result, elapsed

    return wrapper


def format_time(seconds: float) -> str:
    """
    Format elapsed time into a human-readable string.

    Args:
        seconds: Elapsed time in seconds.

    Returns:
        Formatted string, e.g. "245.32 ms" or "1.245 s".
    """
    if seconds < 1:
        return f"{seconds * 1000:.3f} ms"
    return f"{seconds:.3f} s"


def format_bytes_as_hex(data: bytes) -> str:
    """
    Convert raw bytes into a lowercase hex string.

    Args:
        data: Raw bytes (e.g. a salt or digest).

    Returns:
        Hex-encoded string representation.
    """
    return data.hex()


def load_wordlist(filepath: str) -> list[str]:
    """
    Load a newline-delimited wordlist file (e.g. common passwords).

    Args:
        filepath: Path to the text file, one password per line.

    Returns:
        List of stripped, non-empty password strings.

    Raises:
        FileNotFoundError: If the wordlist file does not exist.
    """
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            return [line.strip() for line in f if line.strip()]
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            f"Wordlist not found at '{filepath}'. "
            "Ensure the data/ directory is intact."
        ) from exc


def estimate_crack_time_seconds(entropy_bits: float, guesses_per_second: float = 1e10) -> float:
    """
    Estimate worst-case brute-force crack time from entropy.

    Args:
        entropy_bits: Estimated password entropy in bits.
        guesses_per_second: Attacker throughput assumption
            (default 1e10 = modern GPU rig cracking fast unsalted hashes).

    Returns:
        Estimated seconds to exhaust the keyspace (average case = half of this).
    """
    keyspace = 2 ** entropy_bits
    return keyspace / guesses_per_second


def humanize_duration(seconds: float) -> str:
    """
    Convert a large duration in seconds into a human-readable string
    (seconds -> minutes -> hours -> days -> years -> centuries).

    Args:
        seconds: Duration in seconds.

    Returns:
        Human-friendly string, e.g. "3.2 thousand years".
    """
    if seconds < 1:
        return "instantly"

    units = [
        ("seconds", 1),
        ("minutes", 60),
        ("hours", 3600),
        ("days", 86400),
        ("years", 31_536_000),
        ("centuries", 3_153_600_000),
    ]

    value = seconds
    label = "seconds"
    for unit_name, unit_seconds in units:
        if seconds < unit_seconds * 1000 or unit_name == "centuries":
            value = seconds / unit_seconds
            label = unit_name
            break

    if value > 1_000_000:
        return f"{value:.2e} {label}"
    return f"{value:,.1f} {label}"
