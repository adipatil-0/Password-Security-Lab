"""Page 8: Security Best Practices — OWASP/NIST-aligned recommendation dashboard."""

import streamlit as st

from modules.recommendations import get_practices_by_category

st.set_page_config(page_title="Best Practices", page_icon="🛡️", layout="wide")

st.title("🛡️ Security Best Practices")
st.markdown(
    "A reference dashboard of password storage best practices, aligned "
    "with OWASP and NIST guidance."
)

tab1, tab2 = st.tabs(["✅ Do", "🚫 Avoid"])

with tab1:
    for card in get_practices_by_category("do"):
        with st.container():
            st.markdown(
                f"""
                <div class="lab-card">
                <h3>{card.icon} {card.title}</h3>
                <p><b>{card.summary}</b></p>
                <p>{card.details}</p>
                </div>
                """,
                unsafe_allow_html=True,
            )

with tab2:
    for card in get_practices_by_category("avoid"):
        with st.container():
            st.markdown(
                f"""
                <div class="lab-card">
                <h3>{card.icon} {card.title}</h3>
                <p><b>{card.summary}</b></p>
                <p>{card.details}</p>
                </div>
                """,
                unsafe_allow_html=True,
            )

st.markdown("---")
st.markdown("### 📘 Further Reading")
st.markdown(
    """
    - [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
    - [NIST SP 800-63B Digital Identity Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html)
    """
)
