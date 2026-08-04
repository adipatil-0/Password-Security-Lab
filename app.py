"""
app.py
------
Password Security Lab — main entry point.

Educational cybersecurity platform demonstrating password hashing,
salting, key stretching, rainbow table attacks, and secure storage
best practices. This file renders the Home page; Streamlit's native
multi-page routing (pages/ directory) handles the rest.
"""

import streamlit as st

st.set_page_config(
    page_title="Password Security Lab",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)

# --------------------------------------------------------------------------
# Global dark cyberpunk theme (CSS injection)
# --------------------------------------------------------------------------
CUSTOM_CSS = """
<style>
    .stApp {
        background-color: #0a0e17;
    }
    section[data-testid="stSidebar"] {
        background-color: #0d1420;
        border-right: 1px solid #1e2a3a;
    }
    h1, h2, h3 {
        color: #00d9ff !important;
    }
    p, li, span, label {
        color: #c5d1de;
    }
    .lab-card {
        background: linear-gradient(145deg, #101826, #0c121d);
        border: 1px solid #1e3a4a;
        border-radius: 12px;
        padding: 1.4rem 1.6rem;
        margin-bottom: 1rem;
        box-shadow: 0 0 18px rgba(0, 217, 255, 0.05);
    }
    .lab-card h3 {
        margin-top: 0;
    }
    .metric-badge {
        display: inline-block;
        padding: 0.25rem 0.7rem;
        border-radius: 6px;
        font-size: 0.8rem;
        font-weight: 600;
        margin-right: 0.4rem;
    }
    .badge-secure { background: #0a3d2e; color: #4ade80; }
    .badge-insecure { background: #3d0a0a; color: #f87171; }
    .badge-neutral { background: #1e2a3a; color: #00d9ff; }
    div.stButton > button {
        background: linear-gradient(135deg, #00d9ff, #0088aa);
        color: #06121a;
        font-weight: 700;
        border: none;
        border-radius: 8px;
    }
    div.stButton > button:hover {
        background: linear-gradient(135deg, #33e3ff, #00a8d4);
        color: #06121a;
    }
    code {
        color: #00d9ff !important;
        background-color: #10202a !important;
    }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

# --------------------------------------------------------------------------
# Header
# --------------------------------------------------------------------------
st.title("🔐 Password Security Lab")
st.markdown(
    "#### Interactive Password Hashing & Security Demonstration Platform"
)
st.markdown(
    "An educational cybersecurity tool for SOC Analysts, students, and "
    "developers to understand how modern systems store passwords securely "
    "— and why legacy approaches fail."
)

st.markdown("---")

# --------------------------------------------------------------------------
# Feature overview cards
# --------------------------------------------------------------------------
col1, col2 = st.columns(2)

with col1:
    st.markdown(
        """
        <div class="lab-card">
        <h3>🧬 Hash Generator</h3>
        <p>Hash any password using MD5, SHA1, SHA256, SHA512, PBKDF2,
        bcrypt, and Argon2 — see the raw output, timing, and security
        rating for each.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown(
        """
        <div class="lab-card">
        <h3>🧂 Salting Demonstration</h3>
        <p>Watch identical passwords produce identical unsalted hashes,
        then unique salted hashes — and understand why that single
        difference defeats rainbow tables.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown(
        """
        <div class="lab-card">
        <h3>⏱️ Key Stretching</h3>
        <p>Slide through PBKDF2 iteration counts from 1,000 to 250,000
        and watch hashing time scale — the core idea behind
        brute-force resistance.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown(
        """
        <div class="lab-card">
        <h3>📊 Password Strength Analyzer</h3>
        <p>Real-time entropy calculation, character diversity checks,
        and estimated brute-force crack time.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

with col2:
    st.markdown(
        """
        <div class="lab-card">
        <h3>⚖️ Algorithm Comparison</h3>
        <p>Side-by-side comparison table of all 7 algorithms: salt
        support, key stretching, memory-hardness, speed, and
        production-readiness.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown(
        """
        <div class="lab-card">
        <h3>🌈 Rainbow Table Attack Simulation</h3>
        <p>Search a precomputed hash table built from common breached
        passwords — then see the same attack fail completely against
        a salted hash.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown(
        """
        <div class="lab-card">
        <h3>🏎️ Hash Benchmark</h3>
        <p>Interactive charts comparing execution time, estimated memory
        usage, and security posture across every algorithm.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown(
        """
        <div class="lab-card">
        <h3>🛡️ Security Best Practices</h3>
        <p>OWASP and NIST-aligned recommendations: what to use, what to
        avoid, and why — in a scannable reference dashboard.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

st.markdown("---")
st.info(
    "👈 Use the sidebar to navigate between modules. Each page includes "
    "an interactive demo, educational explanation, real-world use case, "
    "and best-practice guidance."
)

st.markdown(
    """
    <div style="text-align:center; color:#5a6b7a; margin-top:2rem; font-size:0.85rem;">
    Password Security Lab — Educational Tool. Not intended for production
    authentication systems. All hashing is performed locally; no data is
    transmitted or stored externally.
    </div>
    """,
    unsafe_allow_html=True,
)
