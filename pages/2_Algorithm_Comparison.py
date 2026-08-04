"""Page 2: Algorithm Comparison — side-by-side comparison table."""

import pandas as pd
import streamlit as st

from modules.hashing import ALGORITHM_INFO

st.set_page_config(page_title="Algorithm Comparison", page_icon="⚖️", layout="wide")

st.title("⚖️ Algorithm Comparison")
st.markdown(
    "A side-by-side breakdown of every algorithm's properties. "
    "🟩 Green rows are safe for password storage. 🟥 Red rows are not."
)

rows = []
for name, info in ALGORITHM_INFO.items():
    rows.append({
        "Algorithm": name,
        "Hash Length (bits)": info["hash_length_bits"],
        "Salt Support": info["salt_support"],
        "Key Stretching": "✅" if info["key_stretching"] else "❌",
        "Memory Hard": "✅" if info["memory_hard"] else "❌",
        "Speed": info["speed"],
        "Security": info["security"],
        "Production Ready": "✅" if info["production_ready"] else "❌",
        "Recommended": "✅" if info["recommended"] else "❌",
    })

df = pd.DataFrame(rows)


def highlight_row(row: pd.Series) -> list[str]:
    """Color-code rows green (recommended) or red (not recommended)."""
    is_recommended = row["Recommended"] == "✅"
    color = "background-color: #0a2e1f" if is_recommended else "background-color: #2e0a0a"
    return [color] * len(row)


styled = df.style.apply(highlight_row, axis=1)
st.dataframe(styled, use_container_width=True, hide_index=True)

st.markdown("---")

with st.expander("📚 How to Read This Table"):
    st.markdown(
        """
        - **Salt Support**: Whether the algorithm handles salting automatically,
          or requires the developer to implement it manually (error-prone).
        - **Key Stretching**: Whether the algorithm deliberately slows down
          computation to resist brute-force attacks.
        - **Memory Hard**: Whether the algorithm requires significant RAM per
          hash attempt, resisting cheap parallel cracking on GPUs/ASICs.
        - **Production Ready**: Whether security professionals currently
          consider this algorithm safe to use for new systems.
        """
    )

with st.expander("✅ Best Practices"):
    st.markdown(
        "For any new system: **Argon2id** is the OWASP first choice, "
        "**bcrypt** is the reliable, widely-supported second choice, and "
        "**PBKDF2** is the fallback for FIPS-140 compliance requirements. "
        "Everything else on this table should be treated as broken for "
        "password storage, regardless of how it's used elsewhere (e.g. "
        "SHA256 is fine for file integrity checks — just not passwords)."
    )
