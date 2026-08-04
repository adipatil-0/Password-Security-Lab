"""Page 4: Rainbow Table Simulation — attack unsalted vs salted hashes."""

import hashlib

import streamlit as st

from modules.rainbow import load_rainbow_table, lookup_hash, simulate_salted_lookup

st.set_page_config(page_title="Rainbow Table", page_icon="🌈", layout="wide")

st.title("🌈 Rainbow Table Attack Simulation")
st.markdown(
    "A rainbow table is a precomputed hash → password lookup. Below is a "
    "miniature one built from common breached passwords. Try attacking "
    "an unsalted hash, then watch the same attack fail against a salted one."
)

table = load_rainbow_table()
st.caption(f"Loaded rainbow table with {len(table)} precomputed common passwords.")

with st.expander("👀 View the wordlist used to build this table"):
    st.write(sorted(table.values()))

tab1, tab2 = st.tabs(["🔓 Attack an Unsalted Hash", "🔒 Attack a Salted Hash"])

with tab1:
    st.markdown("Pick a common password, hash it with plain SHA256, and search the table.")
    common_pw = st.selectbox("Choose a password to simulate", sorted(table.values()))
    if st.button("🔍 Compute Hash & Search Table"):
        target_hash = hashlib.sha256(common_pw.encode()).hexdigest()
        st.code(target_hash, language=None)
        result = lookup_hash(target_hash, table)
        if result.found:
            st.error(f"🚨 PASSWORD RECOVERED: `{result.recovered_password}`")
            st.markdown("The unsalted hash matched a table entry instantly — no cracking needed.")
        else:
            st.success("Not found in table.")

with tab2:
    st.markdown("Now the same password gets a random salt before hashing.")
    common_pw2 = st.selectbox("Choose a password", sorted(table.values()), key="salted_select")
    if st.button("🔍 Compute Salted Hash & Search Table"):
        result = simulate_salted_lookup(common_pw2, table)
        st.code(result.query_hash, language=None)
        if result.found:
            st.error("Unexpectedly found (should not happen with salting).")
        else:
            st.success("🛡️ NOT FOUND — the rainbow table is completely defeated by salting.")
            st.markdown(
                "Even though this exact password exists in our table, the "
                "random salt changed the output hash completely, making the "
                "precomputed table useless for this attack."
            )

st.markdown("---")

with st.expander("📚 Real-World Use Case"):
    st.markdown(
        "Attackers maintain rainbow tables covering billions of common "
        "passwords, generated once and reused against any unsalted hash "
        "dump they obtain. Sites that failed to salt (like the 2012 "
        "LinkedIn breach) saw the vast majority of their user passwords "
        "recovered within hours."
    )

with st.expander("✅ Best Practices"):
    st.markdown(
        "Salting doesn't just slow attackers down — it makes precomputed "
        "attacks like this **structurally impossible**, forcing attackers "
        "back to brute-forcing each hash individually, which is exactly "
        "what key stretching (bcrypt/Argon2/PBKDF2) is designed to make slow."
    )
