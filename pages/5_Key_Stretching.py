"""Page 5: Key Stretching — visualize PBKDF2 iteration count vs time."""

import plotly.graph_objects as go
import streamlit as st

from modules.benchmark import run_key_stretching_curve
from modules.hashing import hash_pbkdf2
from modules.utilities import format_time

st.set_page_config(page_title="Key Stretching", page_icon="⏱️", layout="wide")

st.title("⏱️ Key Stretching")
st.markdown(
    "Key stretching deliberately slows down password hashing by repeating "
    "the underlying operation thousands of times. Slide through iteration "
    "counts below and watch the time cost scale."
)

iteration_options = [1_000, 5_000, 10_000, 50_000, 100_000, 250_000]
selected = st.select_slider(
    "PBKDF2 Iteration Count",
    options=iteration_options,
    value=100_000,
)

password = st.text_input("Test password", value="BenchmarkTest123!")

if st.button("⚡ Hash at Selected Iterations", type="primary"):
    result = hash_pbkdf2(password, iterations=selected)
    st.metric("Time Taken", format_time(result.elapsed_seconds))
    st.code(result.hash_value, language=None)

st.markdown("---")
st.subheader("📈 Time vs Iteration Count")

if st.button("📊 Run Full Iteration Curve"):
    with st.spinner("Benchmarking across all iteration counts..."):
        curve = run_key_stretching_curve(password, tuple(iteration_options))

    x_vals = [c[0] for c in curve]
    y_vals = [c[1] * 1000 for c in curve]  # convert to ms

    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=x_vals,
            y=y_vals,
            mode="lines+markers",
            line=dict(color="#00d9ff", width=3),
            marker=dict(size=10, color="#00d9ff"),
        )
    )
    fig.update_layout(
        xaxis_title="Iterations",
        yaxis_title="Time (ms)",
        template="plotly_dark",
        paper_bgcolor="#0a0e17",
        plot_bgcolor="#0a0e17",
        height=450,
    )
    st.plotly_chart(fig, use_container_width=True)

st.markdown("---")

with st.expander("📚 Why Slower Is More Secure"):
    st.markdown(
        "An attacker brute-forcing passwords must repeat the hash "
        "computation for every guess. If one hash takes 1 millisecond, "
        "an attacker can try ~1,000 guesses/second per core. If key "
        "stretching makes one hash take 250 milliseconds instead, that "
        "same attacker's throughput drops 250x — turning a feasible "
        "attack into an impractical one, without meaningfully slowing "
        "down a legitimate login (which only happens once)."
    )

with st.expander("✅ Best Practices"):
    st.markdown(
        """
        - OWASP (2023) recommends **600,000+ iterations** for PBKDF2-HMAC-SHA256.
        - Iteration counts should increase over time as hardware gets faster.
        - bcrypt uses a "cost factor" and Argon2 uses "time cost" — conceptually
          the same idea, tuned per algorithm.
        """
    )
