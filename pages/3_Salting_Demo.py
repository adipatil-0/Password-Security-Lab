"""Page 3: Salting Demonstration — visualize unsalted vs salted hashing."""

import streamlit as st

from modules.salt_demo import run_salt_comparison, explain_rainbow_table_failure

st.set_page_config(page_title="Salting Demo", page_icon="🧂", layout="wide")

st.title("🧂 Salting Demonstration")
st.markdown(
    "Hash the same password twice — once without a salt, once with a "
    "fresh random salt each time — and see why the difference matters."
)

password = st.text_input("Enter a password", value="MyPassword123")

if st.button("🎲 Run Comparison", type="primary"):
    result = run_salt_comparison(password)

    col1, col2 = st.columns(2)

    with col1:
        st.subheader("❌ Without Salt")
        st.markdown(f"**Password:** `{result.password}`")
        st.markdown("**Hash (attempt 1):**")
        st.code(result.unsalted_hash_1.hash_value, language=None)
        st.markdown("**Hash (attempt 2):**")
        st.code(result.unsalted_hash_2.hash_value, language=None)
        if result.unsalted_hashes_match:
            st.error("🔓 Identical hashes! Same password always produces the same output.")
        else:
            st.success("Hashes differ (unexpected for unsalted SHA256).")

    with col2:
        st.subheader("✅ With Random Salt")
        st.markdown(f"**Password:** `{result.password}`")
        st.markdown(f"**Salt 1:** `{result.salted_hash_1.salt_hex}`")
        st.code(result.salted_hash_1.hash_value, language=None)
        st.markdown(f"**Salt 2:** `{result.salted_hash_2.salt_hex}`")
        st.code(result.salted_hash_2.hash_value, language=None)
        if not result.salted_hashes_match:
            st.success("🔒 Different hashes! Each salt produces a unique output.")
        else:
            st.error("Hashes matched (extremely unlikely — check salt generation).")

st.markdown("---")
st.subheader("🌈 Why This Defeats Rainbow Tables")
st.info(explain_rainbow_table_failure())

with st.expander("📚 Real-World Use Case"):
    st.markdown(
        "In 2012, LinkedIn suffered a breach exposing 6.5 million password "
        "hashes stored as **unsalted SHA1**. Because there was no salt, "
        "attackers cracked the vast majority within days using precomputed "
        "lookup tables. A salted bcrypt or Argon2 hash would have made that "
        "attack computationally infeasible."
    )

with st.expander("✅ Best Practices"):
    st.markdown(
        """
        - Never hash passwords without a salt.
        - Use a **new, cryptographically random salt for every password**
          — never reuse a salt across users.
        - Modern libraries (bcrypt, Argon2) handle this automatically —
          don't implement salting manually unless required.
        """
    )
