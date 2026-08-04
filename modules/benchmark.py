"""
benchmark.py
------------
Logic for the Hash Benchmark (Feature 6) and Key Stretching (Feature 5) pages.

Runs every hashing algorithm against the same password and collects
timing data suitable for Plotly bar/line charts.
"""

from __future__ import annotations

from dataclasses import dataclass

from modules.hashing import (
    hash_md5,
    hash_sha1,
    hash_sha256,
    hash_sha512,
    hash_pbkdf2,
    hash_bcrypt,
    hash_argon2,
    ALGORITHM_INFO,
)
from modules.utilities import generate_salt

# Rough relative memory footprint per algorithm, in MB, for educational
# display purposes. bcrypt/PBKDF2 use negligible memory (fast to attack
# with ASICs); Argon2 is deliberately memory-hard.
_ESTIMATED_MEMORY_MB: dict[str, float] = {
    "MD5": 0.001,
    "SHA1": 0.001,
    "SHA256": 0.001,
    "SHA512": 0.001,
    "PBKDF2": 0.01,
    "bcrypt": 4.0,
    "Argon2": 64.0,
}


@dataclass
class BenchmarkRow:
    """Single row of benchmark results for one algorithm."""

    algorithm: str
    time_seconds: float
    time_ms: float
    estimated_memory_mb: float
    security_level: str
    relative_speed_vs_fastest: float


def run_full_benchmark(password: str = "BenchmarkTest123!") -> list[BenchmarkRow]:
    """
    Run every supported hashing algorithm against the same test password
    and collect timing + metadata for comparison charts.

    Args:
        password: Fixed test password used across all algorithms so
            comparisons are apples-to-apples.

    Returns:
        List of BenchmarkRow objects, one per algorithm.
    """
    salt = generate_salt()

    results = [
        hash_md5(password, salt),
        hash_sha1(password, salt),
        hash_sha256(password, salt),
        hash_sha512(password, salt),
        hash_pbkdf2(password, iterations=100_000),
        hash_bcrypt(password, cost_factor=12),
        hash_argon2(password),
    ]

    fastest_time = min(r.elapsed_seconds for r in results) or 1e-9

    rows = []
    for r in results:
        rows.append(
            BenchmarkRow(
                algorithm=r.algorithm,
                time_seconds=r.elapsed_seconds,
                time_ms=r.elapsed_seconds * 1000,
                estimated_memory_mb=_ESTIMATED_MEMORY_MB.get(r.algorithm, 0.0),
                security_level=str(ALGORITHM_INFO[r.algorithm]["security"]),
                relative_speed_vs_fastest=r.elapsed_seconds / fastest_time,
            )
        )
    return rows


def run_key_stretching_curve(
    password: str = "BenchmarkTest123!",
    iteration_steps: tuple[int, ...] = (1_000, 5_000, 10_000, 50_000, 100_000, 250_000),
) -> list[tuple[int, float]]:
    """
    Measure PBKDF2 hashing time across increasing iteration counts, to
    visualize how key stretching deliberately slows down hashing.

    Args:
        password: Fixed test password.
        iteration_steps: Iteration counts to benchmark (Feature 5 slider values).

    Returns:
        List of (iteration_count, elapsed_seconds) tuples.
    """
    curve = []
    for iterations in iteration_steps:
        result = hash_pbkdf2(password, iterations=iterations)
        curve.append((iterations, result.elapsed_seconds))
    return curve
