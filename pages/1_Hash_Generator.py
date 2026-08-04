"""Page 1: Hash Generator — hash a password with all 7 algorithms."""

import streamlit as st

from modules.hashing import (
    hash_md5, hash_sha1, hash_sha256, hash_sha512,
    hash_pbkdf2, hash_bcrypt, hash_argon2, ALGORITHM_INFO,
)
from modules.utilities import generate_salt, format_time

st.set_page_config(page_title="Hash Generator", page_icon="🧬", layout="wide")

st.title("🧬 Password Hash Generator")
st.markdown(
    "Enter any password below to see it hashed with seven different "
    "algorithms — from legacy, insecure digests to modern password-hashing "
    "functions used in production systems today."
)

password = st.text_input(
    "Enter a password to hash",
    value="MySecurePass123!",
    type="default",
    help="This never leaves your machine — all hashing runs locally.",
)

if st.button("🔓 Generate All Hashes", type="primary") or password:
    if not password:
        st.warning("Please enter a password.")
    else:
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

        for r in results:
            info = ALGORITHM_INFO[r.algorithm]
            security = str(info["security"])
            badge_class = "badge-secure" if info["recommended"] else "badge-insecure"

            with st.expander(f"**{r.algorithm}** — {security}", expanded=False):
                col1, col2 = st.columns([3, 1])
                with col1:
                    st.code(r.hash_value, language=None)
                    if r.salt_hex:
                        st.caption(f"Salt: `{r.salt_hex}`")
                with col2:
                    st.metric("Hash Length", f"{r.hash_length_chars} chars")
                    st.metric("Time Taken", format_time(r.elapsed_seconds))
                    st.markdown(
                        f'<span class="metric-badge {badge_class}">{security}</span>',
                        unsafe_allow_html=True,
                    )
                st.markdown(f"**About {r.algorithm}:** {info['description']}")
                st.markdown(
                    f"**Production Ready:** {'✅ Yes' if info['production_ready'] else '❌ No'} "
                    f"&nbsp;|&nbsp; **Recommended:** {'✅ Yes' if info['recommended'] else '❌ No'}"
                )

st.markdown("---")
with st.expander("📚 Real-World Use Case"):
    st.markdown(
        "When you sign up for a website, the server should **never** store "
        "your password as typed. Instead, it runs your password through a "
        "function like bcrypt or Argon2 and stores only the resulting hash. "
        "When you log in later, the server hashes what you typed and "
        "compares it to the stored hash — your actual password is never "
        "saved anywhere, even by the service itself."
    )

with st.expander("✅ Best Practices"):
    st.markdown(
        """
        - Use **bcrypt** or **Argon2** for any new authentication system.
        - Never use **MD5** or **SHA1** for password storage.
        - **PBKDF2** is acceptable when FIPS-140 compliance is required.
        - Always let the algorithm's library manage salting automatically.
        """
    )
