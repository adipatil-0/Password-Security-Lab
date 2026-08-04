"""
strength.py
-----------
Logic for the Password Strength Analyzer page (Feature 7).

Evaluates password strength using character-class diversity, length,
repeated-character/sequential patterns, and a Shannon-style entropy
estimate, then maps the result to a human-readable strength rating
and estimated brute-force crack time.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Optional

from modules.utilities import estimate_crack_time_seconds, humanize_duration

# Small embedded dictionary check. In a production tool this would load
# a much larger wordlist (e.g. rockyou.txt subset); kept small here for
# a self-contained educational demo.
_COMMON_WORDS = {
    "password", "123456", "qwerty", "admin", "welcome", "letmein",
    "monkey", "dragon", "football", "iloveyou", "sunshine", "princess",
    "trustno1", "superman", "hello", "login", "master", "freedom",
}

STRENGTH_LEVELS = ["Very Weak", "Weak", "Medium", "Strong", "Very Strong"]


@dataclass
class StrengthResult:
    """Full breakdown of a password strength analysis."""

    password_length: int
    has_uppercase: bool
    has_lowercase: bool
    has_digits: bool
    has_symbols: bool
    has_repeated_chars: bool
    has_sequential_chars: bool
    is_common_dictionary_word: bool
    entropy_bits: float
    score_0_to_100: int
    strength_label: str
    estimated_crack_time: str
    recommendations: list[str] = field(default_factory=list)


def _character_pool_size(password: str) -> int:
    """
    Estimate the size of the character pool the password draws from,
    used as the base for entropy calculation.

    Args:
        password: Plaintext password to analyze.

    Returns:
        Estimated alphabet size (e.g. 26 for lowercase-only, 95 for
        full printable ASCII with symbols).
    """
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool += 33  # common printable symbols
    return max(pool, 1)


def _has_repeated_chars(password: str, threshold: int = 3) -> bool:
    """
    Detect runs of the same character repeated `threshold`+ times
    (e.g. 'aaa', '111').

    Args:
        password: Plaintext password to analyze.
        threshold: Minimum run length to flag as repeated.

    Returns:
        True if a repeated run is found.
    """
    pattern = r"(.)\1{" + str(threshold - 1) + ",}"
    return bool(re.search(pattern, password))


def _has_sequential_chars(password: str, run_length: int = 3) -> bool:
    """
    Detect ascending sequential runs (e.g. 'abc', '123', 'xyz').

    Args:
        password: Plaintext password to analyze.
        run_length: Minimum sequence length to flag.

    Returns:
        True if a sequential run is found.
    """
    lowered = password.lower()
    for i in range(len(lowered) - run_length + 1):
        window = lowered[i : i + run_length]
        if all(
            ord(window[j + 1]) - ord(window[j]) == 1
            for j in range(len(window) - 1)
        ):
            return True
    return False


def _is_common_word(password: str) -> bool:
    """
    Check whether the password (or its lowercase form) matches a known
    common/breached password.

    Args:
        password: Plaintext password to analyze.

    Returns:
        True if found in the embedded common-password set.
    """
    return password.lower() in _COMMON_WORDS


def calculate_entropy_bits(password: str) -> float:
    """
    Estimate password entropy in bits using log2(pool_size ^ length).

    Args:
        password: Plaintext password to analyze.

    Returns:
        Estimated entropy in bits. Higher = harder to brute-force.
    """
    if not password:
        return 0.0
    pool = _character_pool_size(password)
    return len(password) * math.log2(pool)


def analyze_password_strength(password: str) -> StrengthResult:
    """
    Run a full strength analysis on a password.

    Args:
        password: Plaintext password to analyze.

    Returns:
        StrengthResult with all sub-checks, entropy, score, label,
        estimated crack time, and improvement recommendations.
    """
    length = len(password)
    has_upper = bool(re.search(r"[A-Z]", password))
    has_lower = bool(re.search(r"[a-z]", password))
    has_digit = bool(re.search(r"[0-9]", password))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))
    repeated = _has_repeated_chars(password)
    sequential = _has_sequential_chars(password)
    is_common = _is_common_word(password)

    entropy = calculate_entropy_bits(password)

    # ---- Scoring model (0-100) ----
    score = 0
    score += min(length * 4, 40)  # length contributes up to 40 pts
    score += 10 if has_upper else 0
    score += 10 if has_lower else 0
    score += 10 if has_digit else 0
    score += 15 if has_symbol else 0
    score += min(int(entropy / 2), 15)  # entropy contributes up to 15 pts

    if repeated:
        score -= 15
    if sequential:
        score -= 15
    if is_common:
        score = min(score, 5)  # common passwords are capped near-zero

    score = max(0, min(100, score))

    # Map score -> label
    if score < 20:
        label = "Very Weak"
    elif score < 40:
        label = "Weak"
    elif score < 60:
        label = "Medium"
    elif score < 80:
        label = "Strong"
    else:
        label = "Very Strong"

    crack_seconds = estimate_crack_time_seconds(entropy)
    crack_time_str = humanize_duration(crack_seconds)

    recommendations = _build_recommendations(
        length, has_upper, has_lower, has_digit, has_symbol,
        repeated, sequential, is_common,
    )

    return StrengthResult(
        password_length=length,
        has_uppercase=has_upper,
        has_lowercase=has_lower,
        has_digits=has_digit,
        has_symbols=has_symbol,
        has_repeated_chars=repeated,
        has_sequential_chars=sequential,
        is_common_dictionary_word=is_common,
        entropy_bits=round(entropy, 2),
        score_0_to_100=score,
        strength_label=label,
        estimated_crack_time=crack_time_str,
        recommendations=recommendations,
    )


def _build_recommendations(
    length: int,
    has_upper: bool,
    has_lower: bool,
    has_digit: bool,
    has_symbol: bool,
    repeated: bool,
    sequential: bool,
    is_common: bool,
) -> list[str]:
    """
    Build a list of actionable recommendations based on detected weaknesses.

    Returns:
        List of human-readable improvement suggestions (empty if none needed).
    """
    recs: list[str] = []
    if is_common:
        recs.append("This is a widely known breached/common password. Avoid it entirely.")
    if length < 12:
        recs.append("Increase length to at least 12 characters (16+ recommended).")
    if not has_upper:
        recs.append("Add uppercase letters.")
    if not has_lower:
        recs.append("Add lowercase letters.")
    if not has_digit:
        recs.append("Add numbers.")
    if not has_symbol:
        recs.append("Add symbols (e.g. !@#$%^&*).")
    if repeated:
        recs.append("Avoid repeating the same character 3+ times in a row.")
    if sequential:
        recs.append("Avoid sequential patterns like 'abc' or '123'.")
    if not recs:
        recs.append("Strong password — consider using a password manager to store it safely.")
    return recs
