# 🔐 Password Strength Analyzer

A complete cybersecurity mini-project built with Python that analyzes password strength, generates secure passwords, and stores hashed passwords in a local SQLite database — with both a modern **Tkinter GUI** and a **menu-driven CLI**.

---

## 📌 Project Description

Passwords are the first line of defense in digital security. This tool helps users understand how strong their passwords are, why entropy matters, and how password hashing protects stored credentials. It demonstrates real-world concepts like bcrypt hashing, entropy calculation, and SQL-backed credential management in a beginner-friendly Python project.

---

## ✨ Features

| Feature | Description |
|---|---|
| 🔍 Password Analysis | Scores passwords across 5 criteria |
| 📊 Strength Meter | Animated GUI progress bar with Weak/Medium/Strong rating |
| 🔢 Entropy Calculation | `Entropy = Length × log₂(CharsetSize)` |
| ⚡ Password Generator | Cryptographically secure passwords via `secrets` module |
| 🗂 Passphrase Generator | Human-memorable multi-word passphrases |
| 🚫 Blacklist Check | Flags 30+ common/easily-guessed passwords |
| 💾 Bcrypt Hashing | Passwords hashed with salt before being stored |
| 🗄 SQLite Storage | Hashes persist across sessions; reuse detection on every run |
| ♻️ Reuse Detection | Prevents storing or reusing previously submitted passwords |
| 💡 Suggestions | Actionable tips to improve weak/medium passwords |
| 🖥 Modern GUI | Dark-themed Tkinter interface with real-time updates |
| 📟 CLI Mode | Full menu-driven terminal interface (`--cli` flag) |

---

## 🗂 Project Structure

```
PasswordStrengthAnalyzer/
├── main.py               ← Entry point (GUI by default; --cli for terminal)
├── gui.py                ← Full Tkinter GUI with dark theme & animations
├── password_analyzer.py  ← Core analysis logic (scoring, entropy, suggestions)
├── password_generator.py ← Secure generation using Python secrets module
├── database.py           ← SQLite + bcrypt — store & compare hashed passwords
├── requirements.txt      ← Third-party dependencies (only bcrypt)
├── passwords.db          ← Created automatically on first run
└── README.md             ← This file
```

---

## 🛠 Installation

### 1. Clone / download the project

```bash
git clone <repo-url>
cd PasswordStrengthAnalyzer
```

Or simply copy the folder to your machine.

### 2. Create a virtual environment (recommended)

```bash
python -m venv venv
source venv/bin/activate        # macOS / Linux
venv\Scripts\activate           # Windows
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

> Only one external package is required: **bcrypt**.  
> Everything else (`tkinter`, `sqlite3`, `secrets`, `math`, `re`) is part of Python's standard library.

---

## 🚀 Usage

### Launch the GUI (default)

```bash
python main.py
```

### Launch the CLI

```bash
python main.py --cli
```

### CLI Menu Options

```
═══════════════════════════════════════════════════
     🔐  PASSWORD STRENGTH ANALYZER  🔐
═══════════════════════════════════════════════════
  [1]  Analyze Password
  [2]  Generate Strong Password
  [3]  View Password Security Tips
  [4]  Exit
═══════════════════════════════════════════════════
```

### GUI Walkthrough

1. **Type** a password in the input field — the strength meter updates in real-time.
2. Click **🔍 Analyze** to see the full report: criteria, entropy, crack-time estimate.
3. Click **⚡ Generate Password** to auto-fill a secure 16-character password.
4. Click **💾 Save Password Hash** to store the bcrypt hash in the local SQLite database.  
   The next time you enter the same password, reuse is detected automatically.

---

## 📐 Password Strength Scoring

| Criterion | Points |
|---|---|
| Length ≥ 8 characters | +1 |
| Contains uppercase (A-Z) | +1 |
| Contains lowercase (a-z) | +1 |
| Contains digits (0-9) | +1 |
| Contains special characters | +1 |
| **Total** | **5** |

| Score | Rating |
|---|---|
| 5 | 🟢 **Strong** |
| 3 – 4 | 🟡 **Medium** |
| 0 – 2 | 🔴 **Weak** |

> Blacklisted passwords are capped at score 1 (Weak) regardless of other criteria.

---

## 🧠 Concepts Learned

### 🔐 Password Security
Strong passwords use multiple character types and sufficient length. Avoid personal info, dictionary words, and common patterns.

### 📐 Password Entropy
**Entropy = Length × log₂(Charset Size)**  
Higher entropy in bits = larger search space = harder to brute-force. A 16-character password using all character types reaches ~100 bits — effectively uncrackable.

### 🔑 Bcrypt Hashing
`bcrypt` is a slow, salted hashing algorithm specifically designed for passwords. Unlike MD5/SHA, its cost factor makes brute-force attacks computationally expensive.

### 🗄 SQLite
A lightweight, file-based SQL database that stores hashed passwords locally without needing a server. Great for embedded applications and learning SQL fundamentals.

### 🔒 Secrets Module
Python's `secrets` module provides cryptographically strong random generation — unlike `random`, it's suitable for security-sensitive use cases like password generation.

---

## 📋 Requirements

- Python 3.8+
- bcrypt (`pip install bcrypt`)
- Tkinter (included with most Python installations)

---

## 📜 License

MIT License — free to use, modify, and distribute for educational purposes.

---

*Built as a cybersecurity mini-project. Perfect for learning password security, entropy, hashing, and database integration in Python.*
