"""Page 7: Password Strength Analyzer — entropy, checks, crack-time estimate."""

import plotly.graph_objects as go
import streamlit as st

from modules.strength import analyze_password_strength

st.set_page_config(page_title="Password Strength", page_icon="📊", layout="wide")

st.title("📊 Password Strength Analyzer")
st.markdown(
    "Type a password to see a live breakdown of its strength, entropy, "
    "and estimated brute-force crack time."
)

password = st.text_input("Enter a password to analyze", type="password")

if password:
    result = analyze_password_strength(password)

    col1, col2 = st.columns([1, 1])

    with col1:
        fig = go.Figure(go.Indicator(
            mode="gauge+number",
            value=result.score_0_to_100,
            title={"text": result.strength_label},
            gauge={
                "axis": {"range": [0, 100]},
                "bar": {"color": "#00d9ff"},
                "steps": [
                    {"range": [0, 20], "color": "#3d0a0a"},
                    {"range": [20, 40], "color": "#4a2a0a"},
                    {"range": [40, 60], "color": "#4a4a0a"},
                    {"range": [60, 80], "color": "#1e3d1e"},
                    {"range": [80, 100], "color": "#0a3d2e"},
                ],
            },
        ))
        fig.update_layout(
            template="plotly_dark", paper_bgcolor="#0a0e17",
            height=350, margin=dict(t=60, b=20),
        )
        st.plotly_chart(fig, use_container_width=True)

    with col2:
        st.metric("Entropy", f"{result.entropy_bits} bits")
        st.metric("Estimated Crack Time", result.estimated_crack_time)
        st.metric("Length", f"{result.password_length} characters")

        checks = [
            ("Uppercase letters", result.has_uppercase),
            ("Lowercase letters", result.has_lowercase),
            ("Numbers", result.has_digits),
            ("Symbols", result.has_symbols),
            ("No repeated characters", not result.has_repeated_chars),
            ("No sequential patterns", not result.has_sequential_chars),
            ("Not a common password", not result.is_common_dictionary_word),
        ]
        for label, passed in checks:
            st.markdown(f"{'✅' if passed else '❌'} {label}")

    st.markdown("### 💡 Recommendations")
    for rec in result.recommendations:
        st.markdown(f"- {rec}")

st.markdown("---")

with st.expander("📚 What Is Entropy?"):
    st.markdown(
        "Entropy measures how unpredictable a password is, in bits. Each "
        "additional bit of entropy doubles the number of guesses an "
        "attacker needs to try. It's calculated from both password length "
        "and the size of the character pool used (lowercase only vs. "
        "mixed-case with symbols, for example)."
    )

with st.expander("✅ Best Practices"):
    st.markdown(
        """
        - Prioritize **length** (12+ characters) over complex substitutions.
        - Avoid dictionary words, even with number/symbol substitutions
          (e.g. `P@ssw0rd` is still weak — it's a known pattern).
        - Use a password manager to generate and store long random passwords.
        - Check new passwords against known breach databases (e.g. Have I Been Pwned).
        """
    )
