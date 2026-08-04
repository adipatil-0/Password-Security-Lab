"""
recommendations.py
-------------------
Content module for the Security Best Practices page (Feature 8).

Centralizes all educational recommendation cards so the UI page stays
thin and the content can be reused/exported (e.g. PDF report) elsewhere.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class BestPracticeCard:
    """A single best-practice recommendation card."""

    title: str
    icon: str
    summary: str
    details: str
    category: str  # "do" or "avoid"


BEST_PRACTICES: list[BestPracticeCard] = [
    BestPracticeCard(
        title="Never Store Plaintext Passwords",
        icon="🚫",
        category="avoid",
        summary="Plaintext storage means one database leak exposes every user's real password.",
        details=(
            "If your database is ever breached, dumped, or backed up insecurely, "
            "plaintext passwords are instantly usable by attackers — no cracking "
            "required. This is the single most damaging password-storage mistake "
            "and has caused some of the largest breaches in history."
        ),
    ),
    BestPracticeCard(
        title="Avoid MD5",
        icon="⚠️",
        category="avoid",
        summary="Cryptographically broken and extremely fast — ideal for attackers, terrible for defenders.",
        details=(
            "Modern GPUs can compute tens of billions of MD5 hashes per second. "
            "Combined with known collision weaknesses, MD5 offers essentially no "
            "protection for password storage."
        ),
    ),
    BestPracticeCard(
        title="Avoid SHA1",
        icon="⚠️",
        category="avoid",
        summary="Deprecated since Google's 2017 SHAttered collision attack.",
        details=(
            "Like MD5, SHA1 is a fast general-purpose digest never designed to "
            "resist brute-force password cracking. It has been formally "
            "deprecated by NIST for most cryptographic uses."
        ),
    ),
    BestPracticeCard(
        title="Use bcrypt",
        icon="✅",
        category="do",
        summary="Battle-tested, auto-salting, tunable cost factor. Safe default since 1999.",
        details=(
            "bcrypt has over two decades of production use and cryptanalysis. "
            "Use a cost factor of at least 12 (2^12 rounds) as of current OWASP "
            "guidance, increasing over time as hardware improves."
        ),
    ),
    BestPracticeCard(
        title="Use Argon2",
        icon="✅",
        category="do",
        summary="OWASP's current #1 recommendation. Memory-hard, GPU/ASIC resistant.",
        details=(
            "Argon2id (the hybrid variant) won the 2015 Password Hashing "
            "Competition and is recommended as the first choice by the OWASP "
            "Password Storage Cheat Sheet when available on your platform."
        ),
    ),
    BestPracticeCard(
        title="Use PBKDF2 (when FIPS compliance is required)",
        icon="✅",
        category="do",
        summary="NIST-approved and FIPS-140 compliant, a solid fallback where bcrypt/Argon2 aren't allowed.",
        details=(
            "OWASP recommends a minimum of 600,000 iterations for "
            "PBKDF2-HMAC-SHA256 as of 2023 guidance. Prefer bcrypt or Argon2 "
            "when FIPS compliance is not a hard requirement, since PBKDF2 is "
            "not memory-hard."
        ),
    ),
    BestPracticeCard(
        title="Always Salt Passwords",
        icon="✅",
        category="do",
        summary="A unique random salt per user defeats rainbow table attacks completely.",
        details=(
            "bcrypt and Argon2 handle this automatically. If you're rolling "
            "PBKDF2 manually, always generate a fresh cryptographically secure "
            "random salt (16+ bytes) per password, and store it alongside the hash."
        ),
    ),
    BestPracticeCard(
        title="Enable Multi-Factor Authentication (MFA)",
        icon="✅",
        category="do",
        summary="Even a perfectly hashed, stolen password is useless without the second factor.",
        details=(
            "MFA (TOTP apps, hardware keys like YubiKey, or push notifications) "
            "dramatically reduces account takeover risk, even in the event of "
            "a full password database compromise."
        ),
    ),
    BestPracticeCard(
        title="Encourage Password Managers",
        icon="✅",
        category="do",
        summary="Lets users have unique, high-entropy passwords per site without memorization burden.",
        details=(
            "Password reuse across sites is one of the top causes of account "
            "takeover via credential-stuffing attacks. Tools like Bitwarden, "
            "1Password, or KeePassXC solve this at the user level."
        ),
    ),
    BestPracticeCard(
        title="Modern Password Policies (NIST SP 800-63B)",
        icon="✅",
        category="do",
        summary="Favor length over complexity; drop forced periodic rotation.",
        details=(
            "Current NIST guidance recommends minimum 8-character (ideally 12+) "
            "passwords, checking against known-breached password lists, and "
            "removing mandatory periodic password changes and arbitrary "
            "complexity rules — both of which push users toward predictable, "
            "weaker patterns."
        ),
    ),
    BestPracticeCard(
        title="OWASP Password Storage Cheat Sheet",
        icon="📘",
        category="do",
        summary="The canonical reference for password storage implementation details.",
        details=(
            "OWASP maintains an actively updated cheat sheet covering algorithm "
            "choice, work factor tuning, pepper usage, and migration strategies "
            "for legacy hash upgrades. Treat it as the authoritative source "
            "when implementing production authentication systems."
        ),
    ),
    BestPracticeCard(
        title="NIST Password Guidelines (SP 800-63B)",
        icon="📘",
        category="do",
        summary="The US federal standard for digital identity and authentication.",
        details=(
            "NIST SP 800-63B defines memorized secret (password) requirements "
            "used as a baseline across government and industry, including "
            "screening against compromised-password lists and rate-limiting "
            "authentication attempts."
        ),
    ),
]


def get_practices_by_category(category: str) -> list[BestPracticeCard]:
    """
    Filter best-practice cards by category.

    Args:
        category: Either "do" or "avoid".

    Returns:
        List of matching BestPracticeCard objects.
    """
    return [card for card in BEST_PRACTICES if card.category == category]
