"""Page 6: Hash Benchmark — compare speed/memory/security across algorithms."""

import pandas as pd
import plotly.express as px
import streamlit as st

from modules.benchmark import run_full_benchmark

st.set_page_config(page_title="Hash Benchmark", page_icon="🏎️", layout="wide")

st.title("🏎️ Hash Benchmark")
st.markdown(
    "Every algorithm hashed against the same password, measured for "
    "execution time and estimated memory usage."
)

if st.button("🚀 Run Benchmark", type="primary"):
    with st.spinner("Benchmarking all 7 algorithms..."):
        rows = run_full_benchmark()

    df = pd.DataFrame([{
        "Algorithm": r.algorithm,
        "Time (ms)": round(r.time_ms, 4),
        "Est. Memory (MB)": r.estimated_memory_mb,
        "Security Level": r.security_level,
        "Relative Speed": round(r.relative_speed_vs_fastest, 1),
    } for r in rows])

    st.session_state["benchmark_df"] = df

if "benchmark_df" in st.session_state:
    df = st.session_state["benchmark_df"]

    st.dataframe(df, use_container_width=True, hide_index=True)

    col1, col2 = st.columns(2)

    with col1:
        fig1 = px.bar(
            df, x="Algorithm", y="Time (ms)",
            color="Security Level",
            title="Execution Time by Algorithm",
            log_y=True,
        )
        fig1.update_layout(template="plotly_dark", paper_bgcolor="#0a0e17", plot_bgcolor="#0a0e17")
        st.plotly_chart(fig1, use_container_width=True)

    with col2:
        fig2 = px.bar(
            df, x="Algorithm", y="Est. Memory (MB)",
            color="Security Level",
            title="Estimated Memory Usage by Algorithm",
        )
        fig2.update_layout(template="plotly_dark", paper_bgcolor="#0a0e17", plot_bgcolor="#0a0e17")
        st.plotly_chart(fig2, use_container_width=True)

    csv = df.to_csv(index=False)
    st.download_button(
        "📥 Export Benchmark Results as CSV",
        data=csv,
        file_name="hash_benchmark_results.csv",
        mime="text/csv",
    )

st.markdown("---")

with st.expander("📚 Why Is MD5/SHA256 Fast, and bcrypt/Argon2 Slow?"):
    st.markdown(
        "MD5, SHA1, SHA256, and SHA512 were designed for **speed** — they're "
        "used in contexts like TLS, file integrity checks, and blockchain "
        "where fast hashing is a feature. bcrypt and Argon2 were purpose-built "
        "for password storage, where **slowness is a deliberate security "
        "feature** that makes brute-force attacks computationally expensive."
    )

with st.expander("✅ Best Practices"):
    st.markdown(
        "A login taking an extra 200-400ms is imperceptible to a real user "
        "logging in once. That same 200-400ms, multiplied across billions "
        "of brute-force attempts, is the difference between a password "
        "cracking in seconds versus centuries."
    )
