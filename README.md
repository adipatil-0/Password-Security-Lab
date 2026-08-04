# 🔐 Password Security Lab

**Interactive Password Hashing & Security Demonstration Platform**

An educational cybersecurity tool built with Python and Streamlit that teaches how modern systems securely store passwords — and why legacy approaches fail. Designed for students, SOC Analysts, cybersecurity engineers, and developers.

> ⚠️ This is an **educational demonstration tool**, not a login system or production authentication library. All hashing runs locally; no data is transmitted or persisted externally.

---

## 🌐 Live Demo

**[https://password-security-lab-1.onrender.com](https://password-security-lab-1.onrender.com)**

> Hosted on Render's free tier — the instance spins down after 15 minutes of inactivity, so the first request after idling may take 30–50 seconds to wake up.

---

## 📸 Screenshots

*(Add screenshots here after running the app locally — e.g. `assets/screenshot_home.png`, `assets/screenshot_benchmark.png`)*

---

## 🎯 Overview

Password Security Lab walks through the full lifecycle of password storage security, from insecure legacy hashing to modern, purpose-built password hashing functions:

- **One-way hashing** — MD5, SHA1, SHA256, SHA512
- **Purpose-built password hashing** — PBKDF2, bcrypt, Argon2
- **Salting** — why identical passwords must never produce identical hashes
- **Key stretching** — why slow hashing is a deliberate security feature
- **Rainbow table attacks** — simulated precomputed hash-lookup attacks
- **Password strength analysis** — entropy, crack-time estimation
- **Hash benchmarking** — speed/memory tradeoffs across algorithms
- **Secure storage best practices** — OWASP & NIST aligned guidance

---

## ✨ Features

| # | Page | Description |
|---|------|-------------|
| 1 | **Hash Generator** | Hash any password with all 7 algorithms; view hash, timing, salt, security rating |
| 2 | **Algorithm Comparison** | Color-coded comparison table across 9 properties per algorithm |
| 3 | **Salting Demo** | Side-by-side unsalted vs. salted hashing, live |
| 4 | **Rainbow Table Simulation** | Attack a mini precomputed hash table; watch salting defeat it |
| 5 | **Key Stretching** | Slider-driven PBKDF2 iteration count vs. time, with live chart |
| 6 | **Hash Benchmark** | Execution time & estimated memory across all algorithms, exportable to CSV |
| 7 | **Password Strength Analyzer** | Entropy calculation, character checks, crack-time estimate, gauge chart |
| 8 | **Security Best Practices** | OWASP/NIST-aligned Do/Avoid recommendation dashboard |

---

## 🏗️ Architecture

The project separates **UI** (`pages/`) from **logic** (`modules/`) — every hashing, benchmarking, and analysis function is independently testable without Streamlit running, following clean software architecture principles.

```
User Input (Streamlit UI)
        ↓
   pages/*.py  (presentation layer only)
        ↓
   modules/*.py  (pure business logic, fully unit-testable)
        ↓
hashlib / bcrypt / argon2-cffi  (underlying crypto libraries)
```

---

## 📁 Folder Structure

```
Password-Security-Lab/
├── app.py                          # Home page + dark theme + navigation
├── requirements.txt
├── README.md
├── .gitignore
│
├── modules/                        # Pure logic — no Streamlit imports
│   ├── hashing.py                  # 7 algorithm wrappers + metadata registry
│   ├── benchmark.py                # Timing/memory benchmarking
│   ├── rainbow.py                  # Rainbow table build/save/load/lookup
│   ├── strength.py                 # Entropy + strength scoring
│   ├── salt_demo.py                # Unsalted vs salted comparison logic
│   ├── recommendations.py          # Best-practice content cards
│   └── utilities.py                # Shared helpers (timing, salting, formatting)
│
├── pages/                          # Streamlit auto-routed UI pages
│   ├── 1_Hash_Generator.py
│   ├── 2_Algorithm_Comparison.py
│   ├── 3_Salting_Demo.py
│   ├── 4_Rainbow_Table.py
│   ├── 5_Key_Stretching.py
│   ├── 6_Benchmark.py
│   ├── 7_Password_Strength.py
│   └── 8_Security_Best_Practices.py
│
└── data/
    └── common_passwords.txt        # Wordlist for rainbow table demo
```

---

## 🚀 Installation

**Requirements:** Python 3.10+ (3.12+ recommended), `gcc`/build tools for compiling bcrypt/argon2-cffi native extensions.

```bash
# 1. Clone the repository
git clone <your-repo-url>
cd Password-Security-Lab

# 2. Create a virtual environment
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the app
streamlit run app.py
```

The app will open automatically at `http://localhost:8501`.

---

## 📦 Requirements

```
streamlit>=1.38.0
bcrypt>=4.2.0
argon2-cffi>=23.1.0
pandas>=2.2.0
plotly>=5.24.0
matplotlib>=3.9.0
```

---

## 🎓 Learning Objectives

After using this tool, a learner should be able to:

1. Explain why MD5/SHA1/SHA256 are unsuitable for password storage despite being cryptographically valid hash functions.
2. Describe the role of salting in defeating precomputed (rainbow table) attacks.
3. Explain key stretching and why intentional slowness is a security feature, not a flaw.
4. Distinguish memory-hard algorithms (Argon2) from CPU-only algorithms (bcrypt, PBKDF2) and why that matters against GPU/ASIC attackers.
5. Calculate and interpret password entropy and estimated brute-force crack time.
6. Apply OWASP/NIST current guidance when designing an authentication system.

---

## 🔒 Cybersecurity Concepts Covered

`One-Way Hashing` `Salting` `Key Stretching` `Rainbow Tables` `Brute-Force Resistance` `Memory-Hard Functions` `Password Entropy` `OWASP Password Storage Cheat Sheet` `NIST SP 800-63B` `MFA` `Credential Stuffing`

---

## 🛣️ Future Enhancements

- [ ] PDF report export (full analysis + recommendations)
- [ ] Password history comparison (track strength improvements over time)
- [ ] Light/dark theme toggle
- [ ] Secure random password generator page
- [ ] Have I Been Pwned API integration (k-anonymity range query)
- [ ] Docker container for one-command deployment

---

## 💼 Resume Description

> Built a full-stack educational cybersecurity platform (Python, Streamlit, Plotly) demonstrating password hashing security concepts including salting, key stretching, and rainbow table attacks across 7 hashing algorithms (MD5, SHA-family, PBKDF2, bcrypt, Argon2). Designed a modular architecture separating business logic from UI for full unit-testability, implemented entropy-based password strength scoring, and produced interactive benchmarking dashboards aligned with OWASP/NIST password storage guidance.

---

## 📄 License

MIT License — see `LICENSE` file.

---

## ⚠️ Disclaimer

This tool is for **educational purposes only**. It is not intended to be used as, or integrated into, a production authentication system. Password hashing parameters (iteration counts, cost factors) shown here are illustrative and should be tuned to current OWASP guidance and your own threat model before any production use.
